"""Discovery from a SIEM: runs a search in Splunk or Microsoft Sentinel and reads TLS and SSH telemetry from the rows.

A row is read like a ``tls_access_logs`` line (``ssl_protocol``, ``ssl_cipher``, ``host``, ``ssl_curve`` and the
other names that collector knows, plus Zeek's ``version``, ``cipher``, ``curve``) or like a Zeek ``ssh`` record
(``kex_alg``, ``host_key_alg``, ``cipher_alg``). ``id.resp_h`` and ``port`` or ``id.resp_p`` place it. A ``count``
(Splunk ``stats count``) or ``count_`` (KQL ``summarize count()``) column says how many connections the row stands
for, so the search can aggregate in the SIEM. Rename columns in the search, or with the ``fields`` option.

Credentials are read from environment variables, never from the manifest: it is copied into the evidence bundle.
Requests are HTTPS only, verified against the system trust store or ``ca_file``, and never follow a redirect,
which would carry the token to another host. Nothing is written: a Splunk search containing a command that
writes or sends is refused, a saved search's included, and so is one using a macro, which cannot be checked.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable

from .. import net
from ..manifest import credential_problem
from ..models import Confidence, FixRoute, LocationKind, Observation
from . import Collector, register
from .common import ssh_findings
from .tls_access_logs import _UNSET, DEFAULT_FIELDS, TLSTally

FIELDS = {
    "protocol": [*DEFAULT_FIELDS["protocol"], "version"],
    "cipher": [*DEFAULT_FIELDS["cipher"], "cipher"],
    "host": [*DEFAULT_FIELDS["host"], "id.resp_h"],
    "group": [*DEFAULT_FIELDS["group"], "curve"],
    "port": ["port", "id.resp_p"],
    "kex_alg": ["kex_alg"],
    "host_key_alg": ["host_key_alg"],
    "cipher_alg": ["cipher_alg"],
    "count": ["count", "count_"],
}
# SPL commands that only read, transform or format results. Anything else is refused: commands that write
# (collect, summaryindex, outputlookup, delete, ...), send (sendemail, sendalert), run code or SQL (script,
# runshellscript, dbxquery), run text that was not checked (savedsearch, from, union, map), reach other
# endpoints (rest), and every command an app adds, whose effects cannot be known here.
SPL_READ_ONLY = frozenset({
    "search", "where", "stats", "eventstats", "streamstats", "tstats", "chart", "timechart", "top", "rare",
    "table", "fields", "rename", "eval", "rex", "spath", "lookup", "inputlookup", "dedup", "sort", "head",
    "tail", "fillnull", "mvexpand", "makemv", "mvcombine", "nomv", "bin", "bucket", "convert", "append",
    "appendcols", "appendpipe", "join", "multisearch", "foreach", "regex", "replace", "addinfo", "addtotals",
    "transaction", "untable", "xyseries", "format", "return", "makeresults", "metadata", "reverse",
    "iplocation", "fieldformat", "extract", "kv", "strcat", "accum", "delta", "uniq",
})
LOG_ANALYTICS = "https://api.loganalytics.io/.default"
# Entra ID sign-in hosts (global, US Government, China). Any other host would be sent the client secret.
AUTHORITIES = {"login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn",
               "login.partner.microsoftonline.cn"}


def refuse_literals(options: dict) -> None:
    """The manifest's check, again for a collector called directly: a credential must not sit in the options."""
    if problem := credential_problem(options):
        raise ValueError(problem)


def secret(options: dict, key: str, default: str) -> str:
    """The value of the environment variable ``options[key]`` names (else ``default``). A name from the options
    is not quoted: one pasted in by mistake may be the credential itself."""
    name = options.get(key, default)
    if not (value := os.environ.get(name)):
        raise ValueError(f"the environment variable options.{key} names is not set" if key in options else
                         f"environment variable {name} is not set")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # the error is raised instead: a redirect would send the token elsewhere


class Client:
    """HTTPS requests to one SIEM, with any error text the API sends back cleared of the credentials."""

    def __init__(self, options: dict) -> None:
        ca_file = options.get("ca_file")  # verifies; ca_file replaces the OS store
        context = net.client_context(cafile=ca_file) if ca_file else net.tls_context()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect)
        self.timeout = float(options.get("timeout", 300))
        self.secrets: list[str] = []

    def open(self, host: str, path: str, form: dict | None = None, body: dict | None = None, token: str | None = None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        data = None
        if form is not None:
            data, headers["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(f"https://{host}{path}", data=data, headers=headers)
        try:
            return self.opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code} from {host}: {self.clean(_api_error(exc))}") from None

    def json(self, *args, **kwargs) -> dict:
        with self.open(*args, **kwargs) as response:
            return json.load(response)

    def clean(self, text: str) -> str:
        for value in self.secrets:  # as sent, and as a form or URL would carry it
            for form in {value, urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value)}:
                text = text.replace(form, "[redacted]")
        return text


def _api_error(exc: urllib.error.HTTPError) -> str:
    """The message in a Splunk (``messages[].text``) or Azure (``error.message``) error body, else the reason."""
    try:
        body = json.loads(exc.read(64 * 1024) or b"null")
    except ValueError:
        body = None
    if isinstance(body, dict):
        if isinstance(error := body.get("error"), dict) and error.get("message"):
            return str(error["message"])[:300]
        if texts := [str(m.get("text")) for m in body.get("messages") or [] if isinstance(m, dict)]:
            return "; ".join(texts)[:300]
    return str(exc.reason)


class Multivalue(Exception):
    """A field held several values (a Splunk multivalue field): which goes with the row's other fields is unknown."""


def _scalar(value):
    if isinstance(value, list):
        values = list(dict.fromkeys(str(v) for v in value if v not in _UNSET))
        if len(values) > 1:
            raise Multivalue
        value = values[0] if values else None
    return None if isinstance(value, dict) else value


def _count(raw) -> int | None:
    """A row's connection count: a positive whole number, else None (a float, a flag, Infinity, a huge value)."""
    if raw in _UNSET:
        return 1
    if isinstance(raw, int) and not isinstance(raw, bool):
        value = raw
    elif isinstance(raw, str) and re.fullmatch(r"[0-9]{1,12}", raw.strip()):
        value = int(raw)
    else:
        return None
    return value if 0 < value < 10**12 else None


class Tally:
    """TLS and SSH connections counted from rows, and the rows that said neither."""

    def __init__(self, options: dict, fallback: str) -> None:
        mapped = options.get("fields", {})
        self.fields = {k: [mapped[k]] if k in mapped else v for k, v in FIELDS.items()}
        self.fallback = fallback  # where rows with no host were seen
        self.tls = TLSTally()
        self.ssh: dict[tuple, int] = {}
        self.rows = self.neither = self.bad_count = self.multivalue = 0

    def add(self, row: dict) -> None:
        self.rows += 1
        try:
            # The first name holding a value: a union of tables has every table's columns, most of them empty.
            values = {k: next((v for n in names if n in row and (v := _scalar(row[n])) not in _UNSET), None)
                      for k, names in self.fields.items()}
        except Multivalue:
            self.multivalue += 1
            return
        get = values.get
        count = _count(get("count"))
        if count is None:  # not a number of connections: the row still shows the algorithms were used
            self.bad_count, count = self.bad_count + 1, 1
        port = get("port")
        if self.tls.add(get, self.fallback, count, port):
            return
        found = ssh_findings(*(None if (v := get(k)) in _UNSET else str(v) for k in ("kex_alg", "host_key_alg", "cipher_alg")))
        if not found:
            self.neither += count
            return
        host = get("host")
        where = (self.fallback, LocationKind.OTHER) if host in _UNSET else \
            (str(host) if port in _UNSET else f"{host}:{port}", None)
        for key in found:
            self.ssh[(*where, *key)] = self.ssh.get((*where, *key), 0) + count

    def results(self, collector: str, target: str, period: str) -> tuple[list[Observation], list[str]]:
        out = self.tls.observations(collector, target) + [
            Observation(
                collector=collector, target=target, location=where, protocol="SSH-2", algorithm_raw=algorithm,
                usage=usage, key_bits=bits, confidence=Confidence.HIGH, evidence=value, count=count, fix_route=route,
                location_kind=kind,
            )
            for (where, kind, algorithm, usage, bits, value, route), count in self.ssh.items()
        ]
        limitations = [
            f"Covers only connections the SIEM recorded in the period searched ({period}), from the sources the "
            "search selects.",
        ]
        if not self.rows:
            limitations.append("The search returned no rows.")
        if self.tls.no_group:
            limitations.append(
                f"{self.tls.no_group} TLS 1.3 connection(s) had no key-exchange group in the results, so it is "
                "reported as unknown. Return it as ssl_curve, or Zeek's curve, if the source records it."
            )
        if self.neither:
            limitations.append(
                f"{self.neither} connection(s) in the results had neither a TLS protocol and cipher nor SSH "
                "algorithms; rename the columns in the search or map them with options.fields."
            )
        if self.bad_count:
            limitations.append(f"{self.bad_count} row(s) had a count that is not a positive whole number; each was "
                               "counted as one connection.")
        if self.multivalue:
            limitations.append(
                f"{self.multivalue} row(s) had several values in one field, which cannot be paired with the row's "
                "other fields, and were not counted; split them in the search (mvexpand) or group by single values."
            )
        return out, limitations


@register
class SplunkSearchCollector(Collector):
    """Target: the Splunk management (REST) endpoint, ``host[:port]``, port 8089 by default."""

    name = "splunk_search"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK
    target_is_endpoint = False
    covers_what_it_reports = True

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        if ("query" in options) == ("saved_search" in options):
            raise ValueError("give exactly one of options.query and options.saved_search")
        refuse_literals(options)
        token = secret(options, "token_env", "SPLUNK_TOKEN")
        host = target if ":" in target else f"{target}:8089"
        client = Client(options)
        client.secrets.append(token)
        earliest, latest = options.get("earliest_time"), options.get("latest_time")
        if "saved_search" in options:
            # Its text is read and run here, so what was checked is what runs.
            namespace = "/".join(urllib.parse.quote(options.get(k, d), safe="") for k, d in (("owner", "-"), ("app", "search")))
            name = urllib.parse.quote(options["saved_search"], safe="")
            entry = client.json(host, f"/servicesNS/{namespace}/saved/searches/{name}?output_mode=json", token=token)
            content = entry["entry"][0]["content"]
            query = content["search"]
            earliest = earliest or content.get("dispatch.earliest_time") or None
            latest = latest or content.get("dispatch.latest_time") or None
        else:
            query = options["query"]
        earliest, latest = earliest or "-7d", latest or "now"
        query = query.strip()
        if not query.startswith("|") and query.split(maxsplit=1)[:1] != ["search"]:
            query = f"search {query}"
        check_spl(query)  # exactly what is sent

        tally = Tally(options, f"{target} search")
        warnings: list[str] = []
        form = {"search": query, "output_mode": "json", "earliest_time": earliest, "latest_time": latest}
        ended: list[bool] = []
        with client.open(host, "/services/search/v2/jobs/export", form=form, token=token) as response:
            for row in splunk_rows(response, warnings, client.clean, ended):
                tally.add(row)
        out, limitations = tally.results(self.name, target, f"{earliest} to {latest}")
        if tally.rows and not ended:
            limitations.append("The results stream did not mark its last row (lastrow), so it may have been cut off "
                               "between rows and the counts may be incomplete.")
        return out, limitations + [f"Splunk warned: {w}" for w in warnings]


def check_spl(query: str) -> None:
    """Refuse a search unless every command in it, subsearches included, is on the read-only list.

    Defence in depth: the token's Splunk role is what guarantees nothing is written. Macros are refused, since
    the server expands them out of sight."""
    if "`" in query:
        raise ValueError("the search uses a macro, whose commands cannot be checked; expand it in the search")
    segments, _ = _pipeline(query, 0, None)
    _check_pipeline(segments, implicit=False)


def _pipeline(text: str, i: int, close: str | None) -> tuple[list[tuple[str, list]], int]:
    """Split ``text`` from ``i`` up to ``close`` on the pipes outside quotes and brackets: a list of (command text,
    [the same split of each [...] in it]). A double-quoted string may hold an escaped quote, as in SPL."""
    segments: list[tuple[str, list]] = []
    current: list[str] = []
    subs: list = []
    while i < len(text):
        c = text[i]
        if c == '"':
            j = i + 1
            while j < len(text) and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= len(text):
                raise ValueError("the search has an unterminated quoted string")
            current.append(text[i:j + 1])
            i = j + 1
            continue
        if c == "[":
            body, i = _pipeline(text, i + 1, "]")
            subs.append(body)
            current.append(" [] ")
            continue
        if c == "]":
            if close != "]":
                raise ValueError("the search has an unmatched ]")
            segments.append(("".join(current), subs))
            return segments, i + 1
        if c == "|":
            segments.append(("".join(current), subs))
            current, subs = [], []
        else:
            current.append(c)
        i += 1
    if close:
        raise ValueError("the search has an unmatched [")
    segments.append(("".join(current), subs))
    return segments, i


def _check_pipeline(segments: list[tuple[str, list]], implicit: bool) -> None:
    """``implicit``: the first segment, without a leading pipe, is an implicit search (a subsearch's). A bracket
    body of appendpipe or foreach is commands instead; a bare first word that is not a read-only command is
    refused either way, so both readings are checked."""
    if len(segments) > 1 and not segments[0][0].strip() and not segments[0][1]:
        segments, implicit = segments[1:], False  # a leading pipe: the first segment names its command
    for n, (text, subs) in enumerate(segments):
        words = text.split()
        if n == 0 and implicit:
            # A bare first word may be a search term or a command name: the subsearch must say which.
            if words and re.fullmatch(r"\w+", words[0]) and words[0].lower() not in SPL_READ_ONLY:
                raise ValueError(f"the subsearch starts with {words[0][:40]}; begin it with search or |")
            command = "search"
        elif not words:
            raise ValueError("the search has an empty command")
        else:
            command = words[0].lower()
        if command not in SPL_READ_ONLY:
            raise ValueError(f"the search uses the {command[:40]} command, which is not on the read-only list; "
                             "the collector runs searches that only read")
        for body in subs:
            _check_pipeline(body, implicit=True)


def splunk_rows(lines: Iterable[bytes], warnings: list[str], clean: Callable[[str], str], ended: list[bool]):
    """The final rows of a ``search/v2/jobs/export`` stream (``output_mode=json``): one JSON object per line,
    ``{"preview": false, "result": {...}}``, the last with ``"lastrow": true`` (noted in ``ended``). Preview rows
    are skipped; a fatal message stops the run."""
    for line in lines:
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            raise RuntimeError("the Splunk results stream was cut off or is not JSON") from None
        for message in item.get("messages") or []:
            text = clean(str(message.get("text")))[:300]
            if message.get("type") in ("FATAL", "ERROR"):
                raise RuntimeError(f"Splunk: {text}")
            if message.get("type") == "WARN":
                warnings.append(text)
        if isinstance(item.get("result"), dict) and not item.get("preview"):
            if item.get("lastrow"):
                ended.append(True)
            yield item["result"]


@register
class SentinelQueryCollector(Collector):
    """Target: the Log Analytics query API host, ``api.loganalytics.azure.com`` (or a sovereign cloud's)."""

    name = "sentinel_query"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK
    target_is_endpoint = False
    covers_what_it_reports = True

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        for key in ("workspace", "query"):
            if not options.get(key):
                raise ValueError(f"options.{key} is required")
        refuse_literals(options)
        client = Client(options)
        token = self.token(client, options)
        timespan = options.get("timespan", "P7D")
        path = f"/v1/workspaces/{urllib.parse.quote(options['workspace'], safe='')}/query"
        result = client.json(target, path, body={"query": options["query"], "timespan": timespan}, token=token)

        tally = Tally(options, f"{target} query")
        for table in result.get("tables") or []:
            names = [c["name"] for c in table.get("columns", [])]
            for row in table.get("rows", []):
                tally.add(dict(zip(names, row, strict=False)))
        out, limitations = tally.results(self.name, target, timespan)
        if isinstance(error := result.get("error"), dict):  # a partial result, such as one over the row limit
            limitations.append(f"Log Analytics returned a partial result: {client.clean(str(error.get('message')))[:300]}")
        return out, limitations

    @staticmethod
    def token(client: Client, options: dict) -> str:
        """A bearer token from the variable ``options.token_env`` names (``SENTINEL_TOKEN``), else one requested
        with the service principal in ``AZURE_TENANT_ID``, ``AZURE_CLIENT_ID`` and ``AZURE_CLIENT_SECRET``."""
        name = options.get("token_env", "SENTINEL_TOKEN")
        if os.environ.get(name):
            token = secret(options, "token_env", "SENTINEL_TOKEN")
        else:
            env = {k: os.environ.get(k) for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")}
            if missing := [k for k, v in env.items() if not v]:
                raise ValueError(f"set {name}, or {', '.join(missing)} for a service principal")
            client.secrets.append(str(env["AZURE_CLIENT_SECRET"]))
            authority = options.get("authority", "login.microsoftonline.com")
            if authority not in AUTHORITIES:
                raise ValueError("options.authority must be an Entra ID sign-in host "
                                 f"({', '.join(sorted(AUTHORITIES))}): the client secret is sent to it")
            reply = client.json(authority, f"/{urllib.parse.quote(str(env['AZURE_TENANT_ID']), safe='')}/oauth2/v2.0/token",
                                form={"grant_type": "client_credentials", "client_id": env["AZURE_CLIENT_ID"],
                                      "client_secret": env["AZURE_CLIENT_SECRET"], "scope": LOG_ANALYTICS})
            token = reply["access_token"]
        client.secrets.append(token)
        return token
