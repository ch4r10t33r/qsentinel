from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

from . import __version__, baseline, bundle, history, intake, intel, net, pipeline, review, review_queue, reviewers
from .agents import NO_CACHE_ENV, AgentLog
from .agents.intel_analyst import propose_updates
from .decisions import DecisionStore
from .decisions import files as decision_files
from .engine.scoring import blocking
from .intel import proposals, refresh
from .knowledge import load_kb
from .manifest import LLMConfig, load_manifest
from .models import Coverage, CryptoAsset, Priority
from .report import backlog, dashboard, sarif

KEY_ENV = "QSENTINEL_BUNDLE_KEY"  # shared secret that authenticates bundles
# Exit status when --fail-on finds a finding at or above its threshold. Apart from 1, every error's
# (and from 2, argparse's usage errors'), so a pipeline can tell "the gate failed" from "the scan failed".
GATE_EXIT = 3
# Exit status when --fail-on finds no open finding but a target was not scanned (or none was): the gate cannot
# pass what nobody looked at. A finding at the threshold still exits GATE_EXIT.
UNSCANNED_EXIT = 4
# What collect, assess and the review commands read and write in an engagement directory.
ARTEFACTS = {
    "manifest.yaml", "observations.jsonl", "coverage.json", "agent_log.jsonl", "bundle.json", "bundle.tar.gz",
    "proposals.json", "decisions.jsonl", "run.json", "inventory.json", "dependencies.json", "cbom.json", "report.md",
    "collect_agent_log.jsonl", "intake_state.json", "reviewers.yaml", "reviewers_anchor.json",
    ".qsentinel.lock",
}


def _refuse_own_file(file: Path, out: Path, what: str) -> None:
    """Refuse to write `what` over one of the engagement's artefacts or anything under its subdirectories."""
    # By file identity, not path text: on a case-insensitive filesystem OUT/INVENTORY.json is
    # out/inventory.json, and a hard link is the artefact under another name.
    target, engagement = file.resolve(), out.resolve()
    inside = [p for p in (target, *target.parents) if p.exists() and p.samefile(engagement)]
    if (inside and (inside[0] != target.parent or target.name.lower() in ARTEFACTS)) or (target.exists() and any(
        (engagement / n).exists() and target.samefile(engagement / n) for n in ARTEFACTS
    )):
        raise ValueError(f"{file} is one of the engagement's own files: write the {what} elsewhere")


def main() -> None:
    parser = argparse.ArgumentParser(prog="qsentinel", description="Post-quantum readiness assessment")
    parser.add_argument("--version", action="version", version=f"qsentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="write an engagement manifest for a repository by answering a few questions")
    p.add_argument("-o", "--out", type=Path, default=Path("engagement.yaml"),
                   help="manifest to write (default engagement.yaml; asked again, and never overwritten unasked)")

    p = sub.add_parser("plan", help="have the planner agent propose targets from client documents")
    p.add_argument("manifest", type=Path)
    p.add_argument("-o", "--out", type=Path, required=True)
    p.add_argument("--docs", type=Path, nargs="+", required=True, help="architecture notes, asset lists, runbooks")

    for name, help_text in [
        ("collect", "scan the manifest's targets plus approved proposals; write an evidence bundle"),
        ("run", "collect, then assess"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("manifest", type=Path)
        p.add_argument("-o", "--out", type=Path, required=True)
    sub.choices["collect"].add_argument(
        "--ship", action="store_true",
        help="then pack the evidence and PUT it to the URL in QSENTINEL_SHIP_URL",
    )
    sub.choices["collect"].add_argument(
        "--busy-wait", type=float, default=bundle.BUSY_WAIT, metavar="SECONDS",
        help="with --ship, how long in all to keep retrying while the intake is busy assessing this engagement "
             f"(default {bundle.BUSY_WAIT:.0f}); after that the next scheduled run delivers",
    )
    p = sub.add_parser("bundle", help="pack the evidence into one verifiable file")
    p.add_argument("out", type=Path)
    p.add_argument("-o", "--file", type=Path, required=True)
    p = sub.add_parser("unpack", help="verify a bundle and extract it into an engagement directory")
    p.add_argument("file", type=Path)
    p.add_argument("-o", "--out", type=Path, required=True)
    p = sub.add_parser("assess", help="classify, score and report on an evidence bundle")
    p.add_argument("out", type=Path, help="engagement directory written by `collect`")
    for name in ("run", "assess"):
        sub.choices[name].add_argument("--intel", type=Path, help="intel pack directory from `intel sync`")
        sub.choices[name].add_argument(
            "--offline", action="store_true",
            help=f"fetch no guidance: assess with the cached or bundled knowledge base, as the report header then "
                 f"says (or set {refresh.OFFLINE_ENV}=1, or guidance.offline in the manifest)",
        )
        sub.choices[name].add_argument(
            "--kb-mirror", metavar="URL",
            help=f"fetch signed knowledge-base releases from this HTTPS address (serving algorithms.yaml and "
                 f"kb_release.json) instead of the qsentinel GitHub releases (or {refresh.MIRROR_ENV}, or "
                 "guidance.mirror in the manifest)",
        )
        sub.choices[name].add_argument(
            "--require-fresh-guidance", nargs="?", type=_days, const=-1, default=None, metavar="DAYS",
            help="fail, before assessing, unless the release source was read for this run and the knowledge base in "
                 "use is the newest it offers (a reachable source with nothing newer than the bundled knowledge base "
                 "passes, however old that is: give DAYS to limit its age too), and when its date is unknown or in "
                 "the future (or guidance.require_fresh and guidance.max_age_days in the manifest)",
        )
        sub.choices[name].add_argument(
            "--fail-on", type=str.lower, choices=[p.value for p in Priority], metavar="SEVERITY",
            help=f"exit with status {GATE_EXIT} when a finding at or above this priority (critical, high, medium, "
                 "low; any case) is neither accepted as a risk nor dismissed by a person; a `describes-crypto` "
                 f"marker's matches are not findings. Otherwise exit with status {UNSCANNED_EXIT} when a target "
                 "was not scanned, or none was. Errors exit with status 1",
        )
        sub.choices[name].add_argument(
            "--sarif", type=Path, metavar="FILE",
            help="also write the findings as SARIF 2.1.0 for code scanning; only files under the current "
                 "directory are written, relative to it, so run from the repository root",
        )
        sub.choices[name].add_argument(
            "--baseline", type=Path, metavar="FILE",
            help="report, gate (--fail-on) and write to SARIF only the places findings are seen that are not in "
                 "this baseline; places are matched by finding id, file and what matched, not by line. With "
                 "--diff, a baseline git tracks is read as of the merge base, so the change cannot edit it",
        )
        sub.choices[name].add_argument(
            "--write-baseline", type=Path, metavar="FILE",
            help="write every place a finding is seen as a baseline for --baseline (finding ids and digests only, "
                 "so it can be committed); not from a --diff scan, which saw only the changed files",
        )
    for name in ("collect", "run"):
        sub.choices[name].add_argument(
            "--diff", metavar="BASE",
            help="scan only the files changed since the merge base of this git ref and HEAD (committed, "
                 "uncommitted and untracked; deleted files are skipped, renamed ones keep their old name for "
                 "--baseline). Code targets only: other targets are scanned in full, saying so. Fails if the "
                 "clone lacks the base (fetch it in a shallow CI checkout)",
        )
    for name in ("collect", "run", "assess"):
        sub.choices[name].add_argument(
            "--no-cache", action="store_true",
            help=f"ask the agents (code analyst, triage, narrative) afresh instead of reusing earlier answers "
                 f"(or set {NO_CACHE_ENV})",
        )

    p = sub.add_parser("review", help="list proposed targets and findings waiting for a person")
    p.add_argument("out", type=Path)
    p.add_argument("--intel", type=Path, help="also list the knowledge-base proposals open in this intel pack")
    p = sub.add_parser("decide", help="approve or reject a proposed target or a finding, or accept a finding's risk")
    p.add_argument("out", type=Path)
    p.add_argument("id")
    p.add_argument("verdict", choices=["approve", "reject", "accept"],
                   help="accept: the finding is real but its risk is accepted; it stays listed, apart from open work")
    p.add_argument("--reason", default="", help="why; required for accept")
    p.add_argument("--intel", type=Path,
                   help="intel pack holding the knowledge-base proposal to decide (approve or accept takes the change)")
    p = sub.add_parser("rate", help="record a reviewer's level (0-4) for a rubric dimension")
    p.add_argument("out", type=Path)
    p.add_argument("dimension")
    p.add_argument("level", type=int)
    p.add_argument("--reason", required=True, help="the evidence that supports this level")
    p = sub.add_parser("cover", help="record a manual review of a coverage area no collector reaches")
    p.add_argument("out", type=Path)
    p.add_argument("area")
    p.add_argument("--reason", required=True, help="what was examined and how")
    p = sub.add_parser("backlog", help="export the findings as migration work items for a tracker")
    p.add_argument("out", type=Path)
    p.add_argument("-o", "--file", type=Path, required=True, help="file to write")
    p.add_argument("--format", choices=["csv", "ado", "json"],
                   help="csv (Jira), ado (Azure DevOps) or json; default: json for a .json file, else csv")
    p.add_argument("--force", action="store_true", help="overwrite an existing file")
    p = sub.add_parser("diff", help="list findings new, resolved or re-rated between two assessments")
    p.add_argument("out", type=Path)
    p.add_argument("--from", dest="frm", help="earlier assessment (a name under history/); default: the one before --to")
    p.add_argument("--to", help="later assessment; default: the latest")
    p.add_argument("--json", action="store_true", help="print the changes as JSON")
    p = sub.add_parser("dashboard", help="write a self-contained HTML dashboard of every recorded assessment")
    p.add_argument("out", type=Path)
    p.add_argument("-o", "--file", type=Path, required=True)
    p = sub.add_parser("verify-report", help="check an issued report's sign-off signature against a root of trust")
    p.add_argument("report", type=Path, help="the issued report.md")
    p.add_argument("--root", required=True, help="the root of trust fingerprint agreed with the assessor (ed25519:...)")
    p.add_argument("--engagement", help="the registry id agreed with it, if any")
    p.add_argument("--previous", type=Path, help="an earlier report issued for the same engagement: this one's "
                   "decision log must extend it")
    p = sub.add_parser("intake", help="receive signed evidence bundles from scheduled collectors")
    p.add_argument("--root", type=Path, required=True, help="directory holding one engagement directory per client")
    p.add_argument("--keys", type=Path, required=True, help="YAML mapping each client_id to its bundle key")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--cert", type=Path, help="TLS certificate chain (PEM)")
    p.add_argument("--key", type=Path, help="TLS private key (PEM)")
    p.add_argument("--assess", action="store_true", help="assess each engagement as its bundle arrives")
    p.add_argument("--max-per-address", type=int, default=intake.MAX_PER_ADDRESS,
                   help=f"connections one source address may hold at once (default {intake.MAX_PER_ADDRESS}); "
                        "behind a proxy every connection comes from the proxy, so raise it there")
    p.add_argument("--allow-llm", action="store_true",
                   help="with --assess, let a delivered manifest's llm settings call a model on your credentials")
    p.add_argument("--allow-classical-tls", action="store_true",
                   help="accept classical key exchange, and OpenSSL older than 3.5: not post-quantum, warned on every start")
    p = sub.add_parser("signoff", help="issue the report once nothing awaits review")
    p.add_argument("out", type=Path)
    for name in ("decide", "rate", "cover", "signoff"):
        sub.choices[name].add_argument("--by", help="who is deciding, where no reviewers are enrolled")
        sub.choices[name].add_argument("--as", dest="reviewer", metavar="ID",
                                       help="enrolled reviewer id, where reviewers are enrolled (with --key)")
        sub.choices[name].add_argument("--key", type=Path, help="that reviewer's private key file")

    reviewer_sub = sub.add_parser("reviewer", help="authenticated reviewers and their roles").add_subparsers(
        dest="reviewer_command", required=True)
    p = reviewer_sub.add_parser("keygen", help="create a reviewer's private key; prints the public key to enrol")
    p.add_argument("-o", "--file", type=Path, required=True, help="where to write the private key (kept by the reviewer)")
    p = reviewer_sub.add_parser("add", help="enrol a reviewer in an engagement or intel pack, with their public key "
                                           "and roles")
    p.add_argument("out", type=Path, help="engagement or intel pack directory")
    p.add_argument("--id", required=True, help="short id, e.g. arao")
    p.add_argument("--name", required=True, help="name recorded on each decision")
    p.add_argument("--role", action="append", choices=reviewers.ROLES, required=True,
                   help="scope: approve targets; review: rule on findings, rate, cover; signoff: issue the report; "
                        "knowledge (intel packs only): decide knowledge-base proposals and release them")
    p.add_argument("--public-key", help="printed by `reviewer keygen`; for the first reviewer, read from --key")
    p.add_argument("--as", dest="reviewer", metavar="ID",
                   help="after the first: the enrolled reviewer enrolling them (signoff; in an intel pack, knowledge)")
    p.add_argument("--key", type=Path,
                   help="with --as, that reviewer's private key; for the first reviewer, the new reviewer's own "
                        "private key, which signs the enrolment and becomes the root of trust")
    p = reviewer_sub.add_parser("revoke", help="stop accepting decisions from a reviewer from now on")
    p.add_argument("out", type=Path)
    p.add_argument("id")
    p.add_argument("--as", dest="reviewer", metavar="ID", required=True,
                   help="the enrolled reviewer revoking them (signoff; in an intel pack, knowledge)")
    p.add_argument("--key", type=Path, required=True, help="that reviewer's private key")
    p = reviewer_sub.add_parser("list", help="list an engagement's reviewers")
    p.add_argument("out", type=Path)
    p = sub.add_parser("queue", help="serve the review queue in a local browser, as one enrolled reviewer")
    p.add_argument("out", type=Path)
    p.add_argument("--as", dest="reviewer", metavar="ID", required=True)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1; any other address needs --allow-remote")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--allow-remote", action="store_true", help="serve on a non-loopback address (plain HTTP)")
    p.add_argument("--public-host", metavar="NAME",
                   help="with --allow-remote, the name reviewers browse to (default: this machine's name when "
                        "listening on every address); only requests for it are answered")

    intel_sub = sub.add_parser("intel", help="guidance intelligence").add_subparsers(dest="intel_command", required=True)
    p = intel_sub.add_parser("sync", help="fetch new guidance and research items")
    p.add_argument("-o", "--out", type=Path, required=True)
    p.add_argument("--propose", action="store_true", help="have the analyst agent propose knowledge-base changes")
    p.add_argument("--llm", action="store_true",
                   help="have the feed triage agent decide which new feed items are relevant (the rules decide "
                        "without it, and for any item the model does not settle); --propose implies it")
    p.add_argument("--model", default=LLMConfig().model)
    p.add_argument("--provider", choices=["anthropic", "bedrock", "vertex"], default="anthropic",
                   help="where the model runs, as in a manifest's llm block")
    p.add_argument("--region", help="bedrock or vertex region")
    p.add_argument("--project-id", help="vertex project")
    p.add_argument("--no-cache", action="store_true",
                   help=f"ask the agents afresh instead of reusing earlier answers (or set {NO_CACHE_ENV})")
    p = intel_sub.add_parser("proposals", help="list knowledge-base proposals and their status")
    p.add_argument("out", type=Path, help="intel pack directory")
    p = intel_sub.add_parser("show", help="show one knowledge-base proposal in full")
    p.add_argument("out", type=Path)
    p.add_argument("id")
    p = intel_sub.add_parser("decide", help="accept (into the pack's knowledge-base overlay) or reject a proposal")
    p.add_argument("out", type=Path)
    p.add_argument("id")
    p.add_argument("verdict", choices=["accept", "reject"])
    p.add_argument("--reason", default="")
    p = intel_sub.add_parser("release", help="fold the pack's accepted changes into a new versioned knowledge base")
    p.add_argument("out", type=Path, help="intel pack directory")
    p.add_argument("--version", required=True, dest="kb_version", help="the new knowledge-base version, e.g. 2026.12.7")
    p.add_argument("-o", "--dest", type=Path, required=True,
                   help="directory to write algorithms.yaml and kb_release.json into")
    p.add_argument("--force", action="store_true", help="overwrite an earlier release's files in that directory")
    p = intel_sub.add_parser("publish", help="sign the bundled knowledge base as a release to publish as kb-<version>")
    p.add_argument("-o", "--dest", type=Path, required=True,
                   help="directory to write algorithms.yaml and kb_release.json into (never overwritten)")
    p.add_argument("--key", type=Path, required=True,
                   help=f"the knowledge-base signing key (Ed25519, from `reviewer keygen`; encrypted keys need "
                        f"{reviewers.PASSPHRASE_ENV})")
    p.add_argument("--by", required=True, help="who or what is publishing, recorded in the release notes")
    p = intel_sub.add_parser("verify-release", help="check a knowledge-base release's signature")
    p.add_argument("dest", type=Path, help="directory holding algorithms.yaml and kb_release.json")
    p.add_argument("--pack", type=Path, help="the intel pack it was released from: its log must hold the signed line")
    for name in ("decide", "release"):
        intel_sub.choices[name].add_argument("--by", help="who is acting, where the pack enrols no reviewers")
        intel_sub.choices[name].add_argument("--as", dest="reviewer", metavar="ID",
                                             help="enrolled knowledge reviewer id, where the pack enrols reviewers")
        intel_sub.choices[name].add_argument("--key", type=Path, help="that reviewer's private key file")

    args = parser.parse_args()
    try:
        _dispatch(args)
    except (ValueError, bundle.StillBusy) as exc:
        parser.exit(1, f"error: {exc}\n")


def _who(args, directory: Path | None = None) -> tuple[str, reviewers.Signer | None]:
    """Who records a decision: free text where no reviewers are enrolled, else an enrolled reviewer and key.
    ``directory`` is an intel pack, whose reviewers are its own; by default the engagement."""
    log = reviewers.ENGAGEMENT_LOG if directory is None else reviewers.PACK_LOG
    directory = args.out if directory is None else directory
    what = "engagement" if log == reviewers.ENGAGEMENT_LOG else "intel pack"
    if reviewers.load(directory, log) is None:
        if args.reviewer or args.key:
            raise ValueError(f"{directory} has no enrolled reviewers: give --by, or enrol reviewers first "
                             "with `qsentinel reviewer add`")
        if not args.by:
            raise ValueError("--by is required: who is deciding")
        return args.by, None
    if args.by:
        raise ValueError(f"this {what} authenticates its reviewers: use --as <id> --key <file> instead of --by")
    if not (args.reviewer and args.key):
        raise ValueError(f"this {what} authenticates its reviewers: give --as <id> and --key <file>")
    signer = reviewers.signer(directory, args.reviewer, args.key)
    return signer.reviewer.name, signer


def _dispatch(args) -> None:
    if args.command == "init":
        from . import init
        try:
            init.main(args.out)
        except (EOFError, KeyboardInterrupt):
            sys.exit("\nqsentinel init needs answers from a terminal; nothing was written.")
    elif args.command == "reviewer":
        if args.reviewer_command == "keygen":
            print(f"private key written to {args.file}; keep it to yourself. Public key to enrol:\n"
                  f"{reviewers.keygen(args.file)}")
        elif args.reviewer_command == "add":
            admin = reviewers.signer(args.out, args.reviewer, args.key) if args.reviewer else None
            own_key = None if args.reviewer else args.key
            public = args.public_key or (reviewers.public_key_of(own_key) if own_key else None)
            if not public:
                raise ValueError("give --public-key (printed by `qsentinel reviewer keygen`)")
            r = reviewers.enrol(args.out, args.id, args.name, args.role, public, signer=admin, key=own_key)
            registry = reviewers.load(args.out)
            assert registry is not None
            print(f"enrolled {r.id} ({r.name}) with roles {', '.join(r.roles)}; from now on every decision in "
                  f"{args.out} must be signed by an enrolled reviewer. Root of trust: {registry.root}")
            if len(registry.reviewers) == 1:
                where = "manifest.yaml" if registry.log == reviewers.ENGAGEMENT_LOG else reviewers.PACK_CONFIG
                print(f"Pin it in {where} (kept where those who can write {args.out} cannot change it): "
                      f"reviewers: {{root: '{registry.root}', engagement: '{registry.engagement}'}}")
        elif args.reviewer_command == "revoke":
            r = reviewers.revoke(args.out, args.id, reviewers.signer(args.out, args.reviewer, args.key))
            print(f"revoked {r.id} from {r.revoked}")
        else:
            registry = reviewers.load(args.out)
            for r in registry.reviewers if registry else []:
                print(f"{r.id}  {r.name}  {', '.join(r.roles)}" + (f"  revoked {r.revoked}" if r.revoked else ""))
            print(reviewers.describe(args.out))

    elif args.command == "queue":
        me = reviewers.signer(args.out, args.reviewer, args.key)
        queue = review_queue.Queue(args.out, me, args.host, args.port, args.allow_remote, args.public_host)
        print(f"review queue for {me.reviewer.name} ({', '.join(me.reviewer.roles)}). Open this link to sign "
              f"in (it works once):\n{queue.login_url}\nStop with Ctrl-C."
              + ("\nIf that name does not reach this machine, restart with --public-host <name>."
                 if args.allow_remote and not args.public_host else ""), flush=True)
        try:
            queue.serve()
        except KeyboardInterrupt:
            pass
        finally:
            queue.close()

    elif args.command == "intel" and args.intel_command == "proposals":
        for p in proposals.load(args.out):
            decided = f" by {p['decided_by']} {p['decided_at'][:10]}" if p["status"] != "pending" else ""
            print(f"{p['id']}  {p['status']}{decided}  {p['change_type']}: {p['detail']}")
        print(f"show one with: qsentinel intel show {args.out} <id>")

    elif args.command == "intel" and args.intel_command == "show":
        found = [p for p in proposals.load(args.out) if p["id"] == args.id]
        if not found:
            raise ValueError(f"no knowledge-base proposal {args.id} in {args.out}")
        print(json.dumps(found[0], indent=2))

    elif args.command == "intel" and args.intel_command == "decide":
        by, signer = _who(args, args.out)
        decision = proposals.decide(args.out, args.id, args.verdict == "accept", by, args.reason, signer=signer)
        print(f"recorded: proposal {decision['id']} {args.verdict}ed by {decision['by']}"
              + ("; added to the pack's knowledge-base overlay, used by `assess --intel`" if decision["applied"]
                 else "; no change applied" + (" (apply it by hand)" if decision["accepted"] else "")))

    elif args.command == "intel" and args.intel_command == "release":
        by, signer = _who(args, args.out)
        notes = proposals.release(args.out, args.kb_version, args.dest, by, signer=signer, force=args.force)
        print(f"knowledge base {notes['version']} (from {notes['base_version']}) with {len(notes['changes'])} accepted "
              f"change(s): {args.dest / 'algorithms.yaml'}, notes in {args.dest / proposals.RELEASE_NOTES}")
        if notes["pending_not_included"]:
            print(f"{notes['pending_not_included']} proposal(s) still pending are not included")
        if signed := notes.get("signed"):
            print(f"signed by {signed['reviewer']} (key {signed['fingerprint']}) under root of trust {signed['root']}")
        print("install it by replacing src/qsentinel/knowledge/algorithms.yaml in a reviewed change")

    elif args.command == "intel" and args.intel_command == "publish":
        notes = refresh.publish(args.dest, args.key, args.by)
        signed = notes["signed"]
        print(f"knowledge base {notes['version']} signed with key {signed['fingerprint']}: "
              f"{args.dest / 'algorithms.yaml'}, {args.dest / proposals.RELEASE_NOTES}")
        print(f"publish both files as the GitHub release kb-{notes['version']}")
        if warning := notes.get("warning"):
            print(f"warning: {warning}", file=sys.stderr)

    elif args.command == "intel" and args.intel_command == "verify-release":
        notes = proposals.read_release(args.dest, args.pack)
        if signed := notes.get("signed"):
            registry = reviewers.load(args.pack, reviewers.PACK_LOG) if args.pack else None
            root = (f"pack root of trust {registry.root} (checked against {args.pack})" if registry else
                    f"root {signed['root']} as the release states it, unchecked: give --pack to check it")
            print(f"knowledge base {notes['version']}: signature holds; released by {signed['reviewer']} "
                  f"(key {signed['fingerprint']}), {root}")
        else:
            print(f"knowledge base {notes['version']}: not signed (released where no reviewers are enrolled)")

    elif args.command == "intel":
        if args.no_cache:
            os.environ[NO_CACHE_ENV] = "1"
        llm = pipeline.llm_from(LLMConfig(enabled=args.llm or args.propose, model=args.model, provider=args.provider,
                                          region=args.region, project_id=args.project_id))
        for source, status in intel.sync(args.out, llm=llm).items():
            print(f"{source}: {status}")
        print(f"feed relevance decided by the model {llm.model}, and by the rules for any item it did not settle"
              if llm is not None else "feed relevance decided by the rules (no model configured: pass --llm)")
        if args.propose:
            assert llm is not None
            found = propose_updates(intel.load(args.out), load_kb(), llm, AgentLog(args.out / "agent_log.jsonl"))
            proposals.merge(args.out, found)
            print(f"{len(found)} proposed knowledge-base change(s); review with: qsentinel intel proposals {args.out}")

    elif args.command == "plan":
        for p in pipeline.plan(args.manifest, args.out, args.docs):
            print(f"{p['id']}  {p['system']} / {p['collector']} / {p['target']}"
                  + ("" if p["in_scope"] else "  [OUTSIDE SCOPE]"))
        print(f"review with: qsentinel review {args.out}")

    elif args.command == "review":
        targets, findings = review.pending(args.out)
        print(f"Proposed targets awaiting approval: {len(targets)}")
        for p in targets:
            print(f"  {p['id']}  {p['system']} / {p['collector']} / {p['target']}"
                  f"{'' if p['in_scope'] else '  [OUTSIDE SCOPE]'}\n      {p['rationale']}")
        print(f"Findings awaiting review: {len(findings)}")
        for a in findings:
            print(f"  {a['id']}  {a['system']} / {a['algorithm']} ({a['usage']}) at {a['locations'][0]}"
                  f"\n      found by {', '.join(a['discovery_methods'])}. {a['review_note']}")
        if args.intel:
            kb_pending = [p for p in proposals.load(args.intel) if p["status"] == "pending"]
            print(f"Knowledge-base proposals awaiting a decision: {len(kb_pending)}")
            for p in kb_pending:
                how = "applied on acceptance" if p.get("change") is not None else "apply by hand once accepted"
                print(f"  {p['id']}  {p['change_type']}: {p['detail']} ({how})\n      {p['item_url']}")
        unrated = review.unrated(args.out)
        print(f"Rubric dimensions not yet rated: {', '.join(unrated) or 'none'}")
        print(f"Coverage areas not examined: {', '.join(review.uncovered(args.out)) or 'none'}")
        print(reviewers.describe(args.out))

    elif args.command == "decide" and args.intel and proposals.find(args.intel, args.id):
        by, signer = _who(args, args.intel)
        decision = proposals.decide(args.intel, args.id, args.verdict != "reject", by, args.reason, signer=signer)
        print(f"recorded: knowledge-base proposal {decision['id']} {'accepted' if decision['accepted'] else 'rejected'} "
              f"by {decision['by']}" + ("; added to the pack's overlay: re-run `assess --intel` to apply"
                                        if decision["applied"] else "; no change applied"))

    elif args.command == "decide":
        by, signer = _who(args)
        if args.verdict == "accept":
            d = review.accept(args.out, args.id, by, args.reason, signer=signer)
        else:
            d = review.decide(args.out, args.id, args.verdict == "approve", by, args.reason, signer=signer)
        follow_up = "collect" if d.subject_type == "target" else "assess"
        print(f"recorded: {d.subject_type} {d.subject_id} {args.verdict.removesuffix('e')}ed by {d.by}; re-run `{follow_up}` to apply")

    elif args.command == "rate":
        by, signer = _who(args)
        d = review.rate(args.out, args.dimension, args.level, by, args.reason, signer=signer)
        print(f"recorded: {d.subject_id} rated level {d.level} by {d.by}; re-run `assess` to apply")

    elif args.command == "cover":
        by, signer = _who(args)
        d = review.cover(args.out, args.area, by, args.reason, signer=signer)
        print(f"recorded: area {d.subject_id} reviewed manually by {d.by}; re-run `assess` to apply")

    elif args.command == "bundle":
        print(f"bundle: {bundle.pack(args.out, args.file, os.environ.get(KEY_ENV))}"
              + ("" if os.environ.get(KEY_ENV) else f" (unsigned: set {KEY_ENV} to authenticate it)"))

    elif args.command == "unpack":
        names = bundle.unpack(args.file, args.out, os.environ.get(KEY_ENV))
        print(f"verified and extracted {', '.join(names)} into {args.out}"
              + ("" if os.environ.get(KEY_ENV) else f" (hashes only: set {KEY_ENV} to check the signature)"))

    elif args.command == "backlog":
        inventory = args.out / "inventory.json"
        if not inventory.exists():
            raise ValueError(f"{args.out} has no assessment yet: run `qsentinel assess {args.out}` first")
        _refuse_own_file(args.file, args.out, "backlog")
        if args.file.exists() and not args.force:
            raise ValueError(f"{args.file} already exists: pass --force to overwrite it")
        if not args.file.parent.is_dir():
            raise ValueError(f"no directory {args.file.parent} to write {args.file.name} into")
        assets = [CryptoAsset(**a) for a in json.loads(inventory.read_text(encoding="utf-8"))]
        if stale := backlog.unapplied(assets, DecisionStore(args.out).latest("finding")):
            raise ValueError(f"{len(stale)} finding ruling(s) are newer than the assessment ({', '.join(stale)}): "
                             f"run `qsentinel assess {args.out}` first so the backlog reflects them")
        work = backlog.items(assets)
        fmt = args.format or ("json" if args.file.suffix.lower() == ".json" else "csv")
        if fmt == "json":
            args.file.write_text(backlog.to_json(work), encoding="utf-8")
        else:
            args.file.write_text(backlog.to_ado(work) if fmt == "ado" else backlog.to_csv(work),
                                 encoding="utf-8", newline="")
        print(f"{len(work)} work item(s) covering {sum(i['findings'] for i in work)} finding(s): {args.file}")
    elif args.command == "diff":
        frm, to, changed = history.compare(args.out, args.frm, args.to)
        note = history.readiness_note(args.out, args.frm, args.to)
        if args.json:
            print(json.dumps({"from": frm, "to": to, "readiness_note": note, **changed}, indent=2))
            return
        if note:
            print(f"note: {note}")
        print(f"{frm} -> {to}: {len(changed['new'])} new, {len(changed['resolved'])} resolved, "
              f"{len(changed['accepted'])} accepted as a risk (not resolved), "
              f"{len(changed['reopened'])} re-opened (accepted or rejected before), "
              f"{history.marked_counts([c['reason'] for c in changed['marked']])} (not resolved), "
              f"{len(changed['unexamined'])} not re-examined (not re-scanned cleanly; not resolved), "
              f"{len(changed['changed'])} re-rated")
        for kind, detail in (("new", None), ("resolved", "reason"), ("accepted", "reason"), ("reopened", "reason"),
                             ("marked", "reason"),
                             ("unexamined", "reason"), ("changed", "change")):
            for item in changed[kind]:
                print(f"  {kind:10} {item['priority']:8} {item['system']} / {item['algorithm']} ({item['usage']})"
                      f" at {item['location']}" + (f"  [{item[detail]}]" if detail else ""))

    elif args.command == "verify-report":
        from .report.verify import verify_report
        checked = verify_report(args.report, args.root, args.engagement, args.previous)
        print(f"verified: {args.report} was signed off by {checked.name} (reviewer {checked.signer}) on "
              f"{checked.signed_at[:10]}, enrolled with signoff under root of trust {checked.root} (registry "
              f"{checked.engagement}), and is unchanged since. Decision log ({checked.form}) head: "
              f"{checked.head['log_lines']} lines, SHA-256 of "
              + (f"its lines {checked.head['log_sha256']}" if checked.form == "full"
                 else f"its last line {checked.head['last_line_sha256']}")
              + (f"; it extends the log {args.previous} was issued on" if args.previous else ""))

    elif args.command == "dashboard":
        _refuse_own_file(args.file, args.out, "dashboard")
        page = dashboard.render(args.out)
        try:
            args.file.write_text(page, encoding="utf-8")  # the page declares utf-8, whatever the locale
        except OSError as exc:
            raise ValueError(f"cannot write {args.file}: {exc}") from exc
        print(f"dashboard: {args.file}")

    elif args.command == "intake":
        if bool(args.cert) != bool(args.key):
            raise ValueError("--cert and --key go together")
        if args.max_per_address < 1:
            raise ValueError("--max-per-address must be at least 1")
        keys = intake.load_keys(args.keys)  # before restarting, so a bad keys file is reported once
        # An empty OPENSSL_CONF counts as unset: OpenSSL then uses its default file, which allows classical groups.
        if args.cert and not args.allow_classical_tls and not os.environ.get("OPENSSL_CONF"):
            _restart_under(intake.PQ_CONF)
        intake.serve(args.root, keys, args.host, args.port, args.cert, args.key,
                     on_received=(lambda d: print(f"report: {pipeline.assess(d, allow_llm=args.allow_llm)}"))
                     if args.assess else None, allow_classical=args.allow_classical_tls,
                     max_per_address=args.max_per_address)

    elif args.command == "signoff":
        review.signoff(args.out, *_who(args))
        print(f"report issued: {args.out / 'report.md'}")

    else:
        url = os.environ.get("QSENTINEL_SHIP_URL")
        if getattr(args, "ship", False):  # checked before collecting, which can take hours, not after
            if not url:
                raise ValueError("--ship needs the upload URL in QSENTINEL_SHIP_URL")
            if (key := os.environ.get(KEY_ENV)) is not None and (problem := bundle.key_problem(key)):
                raise ValueError(f"{KEY_ENV}: {problem}")
        if getattr(args, "sarif", None) and args.out.is_dir():  # before collecting and assessing, as --ship is
            _check_sarif(args)
        if getattr(args, "write_baseline", None):
            if getattr(args, "diff", None):
                raise ValueError("--write-baseline with --diff would record only the changed files: write the "
                                 "baseline from a full scan")
            if args.out.is_dir():  # checked again once assessed, as --sarif is
                _refuse_own_file(args.write_baseline, args.out, "baseline")
        if getattr(args, "baseline", None):  # read now, so a bad file fails before the scan, not after it
            diff_base = args.diff if args.command in ("collect", "run") else _recorded_diff(args.out)
            args.baseline_data = baseline.load(args.baseline, diff_base)
        if args.no_cache:  # before collect, so `run --no-cache` asks the code analyst afresh too
            os.environ[NO_CACHE_ENV] = "1"
        guidance = _refresh_guidance(args) if args.command in ("assess", "run") else None  # before collecting
        if args.command in ("collect", "run"):
            coverage = pipeline.collect(args.manifest, args.out, diff=args.diff)
            for c in coverage:
                print(f"{c.system} / {c.collector} / {c.target}: "
                      + (f"{c.observations} observation(s)" if c.ok else f"NOT SCANNED ({c.error})")
                      + (f" in {len(c.changed)} file(s) changed since {args.diff}" if c.changed is not None
                         else f", scanned in full (--diff cannot narrow {c.collector})" if args.diff and c.ok else "")
                      + (f"; NOT SCANNED, changed but no file to read: {', '.join(c.not_scanned)}" if c.not_scanned
                         else ""))
            if args.diff and _nothing_changed(coverage):
                print(f"--diff {args.diff}: no changed file is left to scan under any code target, so no code was scanned",
                      file=sys.stderr)
        if getattr(args, "ship", False):
            assert url is not None
            packed = bundle.pack(args.out, args.out / "bundle.tar.gz", os.environ.get(KEY_ENV))
            bundle.ship(packed, url, busy_wait=args.busy_wait)
            print(f"shipped {packed.name} ({packed.stat().st_size:,} bytes)")
        if args.command in ("assess", "run"):
            print(f"report: {pipeline.assess(args.out, args.intel, guidance=guidance)}")
            if args.sarif or args.fail_on or args.baseline or args.write_baseline:
                _sarif_and_gate(args)


def _days(text: str) -> int:
    """A number of days for --require-fresh-guidance: a whole number, 0 or more."""
    if not text.isdigit():
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of days (0 or more)")
    return int(text)


def _printable(text: object) -> str:
    """Server text for the terminal: no control character can move the cursor or rewrite earlier lines."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def _refresh_guidance(args) -> refresh.Guidance:
    """Fetch the newest signed knowledge-base release and the guidance published since, before the run; say on
    stderr what happened, and stop here when --require-fresh-guidance is not met."""
    path = args.manifest if args.command == "run" else args.out / "manifest.yaml"
    settings = load_manifest(path).guidance.model_dump() if path.exists() else None  # a missing one fails later
    days = args.require_fresh_guidance
    config = refresh.settings(settings, offline=args.offline, mirror=args.kb_mirror,
                              require_fresh=days is not None, max_age_days=days if days is not None and days >= 0 else None)
    guidance = refresh.refresh(config)
    today = date.today()
    lines = refresh.describe(guidance.info, {"kb_version": guidance.kb.version, "kb_as_of": guidance.kb.as_of}, today)
    print(_printable(lines[0].replace("`", "")), file=sys.stderr)
    errors = [guidance.info["reason"]] if guidance.info["status"] == "fetch_failed" else []
    if errors:  # the report gives only the cause: the full error is said here
        print(f"  {_printable(guidance.info['reason'])}", file=sys.stderr)
    for name, status in guidance.info["feeds"].items():
        if status.startswith("error"):
            errors.append(status)
            print(f"  feed {_printable(name)}: {_printable(status)}", file=sys.stderr)
    if any(refresh.fetch_cause(e) == refresh.CERT_UNVERIFIED for e in errors) and (hint := net.missing_ca_hint()):
        print(f"  {hint}", file=sys.stderr)
    for warning in guidance.warnings:
        print(warning, file=sys.stderr)
    if problem := refresh.freshness_problem(guidance.info, config, today):
        raise ValueError(f"--require-fresh-guidance: {problem}; nothing was assessed")
    return guidance


def _check_sarif(args) -> None:
    _refuse_own_file(args.sarif, args.out, "SARIF")
    if not args.sarif.parent.is_dir():
        raise ValueError(f"no directory {args.sarif.parent} to write {args.sarif.name} into")


def _open_places(a: CryptoAsset, ruling) -> list[str]:
    """Where a finding failing the gate is open: beyond the files a lapsed ruling covered, else everywhere."""
    if ruling is not None and ruling.files:
        covered = {tuple(f) for f in ruling.files}
        if new := [f"{file} in {target}" for target, file in decision_files(a) if (target, file) not in covered]:
            return new
    return a.locations


def _recorded_diff(out: Path) -> str | None:
    """The --diff base an engagement's evidence was collected with, or None for a full scan."""
    try:
        recorded = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    except OSError:
        return None
    return next((c["diff_base"] for c in recorded if c.get("diff_base")), None)


def _nothing_changed(coverage: list[Coverage]) -> bool:
    """A --diff scan in which no code target had a changed file: it looked at no code at all."""
    diffed = [c for c in coverage if c.changed is not None]
    return bool(diffed) and not any(c.changed for c in diffed)


def _sarif_and_gate(args) -> None:
    """Write --write-baseline, narrow to --baseline, write --sarif, then apply --fail-on, from the assessment
    just written."""
    assets = [CryptoAsset(**a) for a in json.loads((args.out / "inventory.json").read_text(encoding="utf-8"))]
    coverage = [Coverage(**c) for c in json.loads((args.out / "coverage.json").read_text(encoding="utf-8"))]
    if args.write_baseline:
        if any(c.changed is not None for c in coverage):
            raise ValueError("this assessment is of a --diff scan, which saw only the changed files: write the "
                             "baseline from a full scan")
        _refuse_own_file(args.write_baseline, args.out, "baseline")
        kb_version = json.loads((args.out / "run.json").read_text(encoding="utf-8")).get("kb_version", "unknown")
        print(f"baseline: {args.write_baseline} ({baseline.write(args.write_baseline, assets, kb_version)} place(s))")
    if args.baseline:
        everything = len(assets)
        known = args.baseline_data
        if note := known.version_note(
                json.loads((args.out / "run.json").read_text(encoding="utf-8")).get("kb_version", "unknown")):
            print(f"baseline: {note}", file=sys.stderr)
        assets, matched = baseline.new_findings(assets, known.places, coverage)
        print(f"baseline: read {known.source}; {matched} place(s) already in {args.baseline} are left out; {len(assets)} of "
              f"{everything} finding(s) are seen in places it does not hold")
    if args.sarif:
        _check_sarif(args)
        log, unplaced = sarif.to_sarif(assets, Path.cwd(), coverage)
        try:
            args.sarif.write_text(json.dumps(log, indent=2), encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot write {args.sarif}: {exc}") from exc
        print(f"sarif: {args.sarif} ({len(log['runs'][0]['results'])} result(s))"
              + (f"; {unplaced} place(s) findings were seen are not in it (no file and line, or a file outside the "
                 "current directory): see the report" if unplaced else ""))
    if not args.fail_on:
        return
    failing = blocking(assets, Priority(args.fail_on))
    rulings = DecisionStore(args.out).latest("finding")
    for a in failing:
        places = _open_places(a, rulings.get(a.id))
        shown = ", ".join(places[:3]) + (f" (+{len(places) - 3} more)" if len(places) > 3 else "")
        print(f"  {a.priority.value:8} {a.system} / {a.algorithm} ({a.usage.value}) at {shown or '?'}  [{a.id}]",
              file=sys.stderr)
    # A target that was not scanned could hold anything: the gate cannot vouch for it.
    unscanned = [c for c in coverage if not c.ok or c.not_scanned]
    for c in unscanned:
        why = (c.error or "no reason recorded") if not c.ok else \
            f"changed path(s) that are no file to read (a submodule or nested repository): {', '.join(c.not_scanned)}"
        print(f"  NOT SCANNED {c.system} / {c.collector} / {c.target}: {why}", file=sys.stderr)
    if failing:
        print(f"fail-on {args.fail_on}: {len(failing)}{' new' if args.baseline else ''} finding(s) at or above it "
              "are neither accepted nor dismissed", file=sys.stderr)
        sys.exit(GATE_EXIT)
    # A --diff scan that found no changed file looked at no code: most often a base equal to HEAD, or a checkout
    # of the base instead of the change. It must not read as a clean pass.
    nothing = _nothing_changed(coverage)
    if unscanned or not coverage or nothing:
        print(f"fail-on {args.fail_on}: " + (f"{len(unscanned)} target(s) were not scanned" if unscanned
                                             else "no target was scanned" if not coverage
                                             else f"--diff {next(c.diff_base for c in coverage if c.diff_base)}: "
                                                  "no changed file is left to scan under any code target, so no code was scanned")
              + ", so the gate cannot pass", file=sys.stderr)
        sys.exit(UNSCANNED_EXIT)
    new = " new" if args.baseline else ""
    scope = (f" in the {len({(c.target, f) for c in coverage for f in c.changed or []})} changed file(s)"
             if any(c.changed is not None for c in coverage) else "")
    print(f"fail-on {args.fail_on}: no{new} open finding at or above it{scope}")


def _restart_under(config: Path) -> None:
    """Run this same command again with OPENSSL_CONF set to ``config``. OpenSSL reads its configuration
    once, when the ssl module first loads, and Python offers no way to set a server's key-exchange groups,
    so the only way to apply them is a process that starts with the variable already set."""
    env = {**os.environ, "OPENSSL_CONF": str(config)}
    # A PyInstaller binary is its own interpreter; otherwise run the package, whatever script started it.
    # -P: `-m` would otherwise put the working directory first on sys.path, so a module planted there (a
    # yaml.py in a writable /work) would run as the intake. The console script never did that.
    argv = [sys.executable, *sys.argv[1:]] if getattr(sys, "frozen", False) else \
        [sys.executable, "-P", "-m", "qsentinel", *sys.argv[1:]]
    sys.stdout.flush()
    if sys.platform == "win32":  # Windows has no exec: the new process would outlive a parent that already returned
        sys.exit(_call_tied(argv, env))
    os.execve(sys.executable, argv, env)


def _call_tied(argv: list[str], env: dict[str, str]) -> int:
    """Run ``argv`` and wait for it, inside a Windows job object that kills it when this process ends,
    however it ends. Stopping the parent (as a service manager or `terminate()` does) otherwise leaves
    the restarted intake serving, with nothing left to stop it."""
    if sys.platform != "win32":
        raise OSError("job objects are Windows-only")
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):  # JOBOBJECT_BASIC_LIMIT_INFORMATION
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class Extended(ctypes.Structure):  # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_uint64 * 6),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = kernel32.CreateJobObjectW(None, None)
    limits = Extended()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    # 9: JobObjectExtendedLimitInformation. The job's only handle is this process's, closed when it ends.
    if not job or not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        raise ctypes.WinError(ctypes.get_last_error())
    child = subprocess.Popen(argv, env=env)
    handle = kernel32.OpenProcess(0x0101, False, child.pid)  # PROCESS_TERMINATE | PROCESS_SET_QUOTA
    if not handle or not kernel32.AssignProcessToJobObject(job, handle):
        child.kill()
        raise ctypes.WinError(ctypes.get_last_error())
    return child.wait()


if __name__ == "__main__":
    main()
