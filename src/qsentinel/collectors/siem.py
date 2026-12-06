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
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable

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
# Options that would put a credential in the manifest, and so in the evidence bundle.
_LITERAL_SECRETS = {"token", "password", "secret", "client_secret", "api_key", "authorization"}
# SPL commands that write to an index, a lookup or a file, send something, or run a script.
_SPL_WRITES = re.compile(
    r"\|\s*(collect|outputlookup|outputcsv|outputtext|delete|sendemail|sendalert|tscollect|mcollect|"
    r"meventcollect|script|run|dump|map)\b", re.IGNORECASE)
LOG_ANALYTICS = "https://api.loganalytics.io/.default"


def refuse_literals(options: dict) -> None:
    if literal := sorted(_LITERAL_SECRETS & {k.lower() for k in options}):
        raise ValueError(f"options.{literal[0]} would put a credential in the manifest, which is copied into the "
                         "evidence bundle: set an environment variable and name it in options.token_env")


def secret(options: dict, key: str, default: str) -> str:
    """The value of the environment variable ``options[key]`` names (else ``default``)."""
    name = options.get(key, default)
    if not (value := os.environ.get(name)):
        raise ValueError(f"environment variable {name} is not set")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # the error is raised instead: a redirect would send the token elsewhere


class Client:
    """HTTPS requests to one SIEM, with any error text the API sends back cleared of the credentials."""

    def __init__(self, options: dict) -> None:
        context = ssl.create_default_context(cafile=options.get("ca_file"))  # verifies; ca_file replaces the store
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
        for value in self.secrets:
            text = text.replace(value, "[redacted]")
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


def _scalar(value):
    """Splunk returns a multivalue field as a list: its first value stands for the row."""
    if isinstance(value, list):
        value = value[0] if value else None
    return None if isinstance(value, dict) else value


class Tally:
    """TLS and SSH connections counted from rows, and the rows that said neither."""

    def __init__(self, options: dict, fallback: str) -> None:
        mapped = options.get("fields", {})
        self.fields = {k: [mapped[k]] if k in mapped else v for k, v in FIELDS.items()}
        self.fallback = fallback  # where rows with no host were seen
        self.tls = TLSTally()
        self.ssh: dict[tuple, int] = {}
        self.rows = self.neither = self.bad_count = 0

    def add(self, row: dict) -> None:
        self.rows += 1

        def get(key: str):
            return next((_scalar(row[n]) for n in self.fields[key] if n in row), None)

        raw = get("count")
        try:
            count = 1 if raw in _UNSET else int(raw)
        except (TypeError, ValueError):
            count = -1
        if count < 1:  # not a number of connections: the row still shows the algorithms were used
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
        return out, limitations


@register
class SplunkSearchCollector(Collector):
    """Target: the Splunk management (REST) endpoint, ``host[:port]``, port 8089 by default."""

    name = "splunk_search"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK
    target_is_endpoint = False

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
        check_spl(query)
        query = query.strip()
        if not query.startswith(("|", "search ")):
            query = f"search {query}"

        tally = Tally(options, f"{target} search")
        warnings: list[str] = []
        form = {"search": query, "output_mode": "json", "earliest_time": earliest, "latest_time": latest}
        with client.open(host, "/services/search/v2/jobs/export", form=form, token=token) as response:
            for row in splunk_rows(response, warnings, client.clean):
                tally.add(row)
        out, limitations = tally.results(self.name, target, f"{earliest} to {latest}")
        return out, limitations + [f"Splunk warned: {w}" for w in warnings]


def check_spl(query: str) -> None:
    """Refuse a search that could write, send or run something. Macros expand to text that cannot be seen here."""
    if m := _SPL_WRITES.search(query):
        raise ValueError(f"the search uses the {m.group(1)} command, which can write, send or run other searches; "
                         "the collector runs read-only searches only")
    if "`" in query:
        raise ValueError("the search uses a macro, whose commands cannot be checked; expand it in the search")


def splunk_rows(lines: Iterable[bytes], warnings: list[str], clean: Callable[[str], str]):
    """The final rows of a ``search/v2/jobs/export`` stream (``output_mode=json``): one JSON object per line,
    ``{"preview": false, "result": {...}}``. Preview rows are skipped; a fatal message stops the run."""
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
            yield item["result"]


@register
class SentinelQueryCollector(Collector):
    """Target: the Log Analytics query API host, ``api.loganalytics.azure.com`` (or a sovereign cloud's)."""

    name = "sentinel_query"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK
    target_is_endpoint = False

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
            reply = client.json(authority, f"/{urllib.parse.quote(str(env['AZURE_TENANT_ID']), safe='')}/oauth2/v2.0/token",
                                form={"grant_type": "client_credentials", "client_id": env["AZURE_CLIENT_ID"],
                                      "client_secret": env["AZURE_CLIENT_SECRET"], "scope": LOG_ANALYTICS})
            token = reply["access_token"]
        client.secrets.append(token)
        return token
