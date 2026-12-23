"""Run production PowerShell against an in-process fake .NET HTTP transport."""

import base64
import datetime as dt
import json
import shutil
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from azure.direct import GRAPH, LOG
from watchtower.core import ROOT
from watchtower.mswire import SourceError
from watchtower.msworker import Worker

T = "10000000-0000-4000-8000-000000000022"
FAKE = r"""
Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public class Fixture : HttpMessageHandler {
 public int calls=0;
 public string auth="";
 protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken c){
  var url=req.RequestUri;
  var body=req.Content==null?"":await req.Content.ReadAsStringAsync();
  if (url.Host=="login.microsoftonline.com"){
   calls++; auth=body;
   return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("{\"access_token\":\"fakeonly\",\"expires_in\":3600,\"token_type\":\"Bearer\"}")};
  }
  if(req.Headers.Authorization.ToString()!="Bearer fakeonly")throw new Exception();
  if(url.Query=="?bad")return new HttpResponseMessage(HttpStatusCode.TooManyRequests){Content=new StringContent("Private text")};
  if(url.Query=="?partial") return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("{\"error\":{}}")};
  var text=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(auth));
  var content=Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(body));
  return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("{\"ts\":\"2026-01-02T03:04:05.001Z\",\"calls\":"+calls+",\"auth\":\""+text+"\",\"body\":\""+content+"\",\"rows\":[[1]]}")};
 }
}
'@ -ReferencedAssemblies System.Net.Http,System.Net.Primitives,System.Runtime
$handler=[Fixture]::new()
"""


def decode(t):
    return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7.5+ required")
class PS(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        d = root / "collectors"
        d.mkdir()
        for script in (ROOT / "collectors").glob("*.ps1"):
            shutil.copy(script, d)
        text = (ROOT / "collectors/Direct.ps1").read_text()
        start = text.index("$handler =")
        end = text.index("$http =")
        (d / "Direct.ps1").write_text(text[:start] + FAKE + text[end:])
        p = patch("watchtower.msworker.ROOT", root)
        p.start()
        self.addCleanup(p.stop)
        self.w = Worker()
        self.addCleanup(self.w.close)
        self.job = dict(
            tenant=T,
            api=GRAPH,
            url=GRAPH + "/v1.0/auditLogs/signIns",
            body=None,
            app=dict(
                id=T, mode="secret", secret="fake +/=&", expires=int(time.time()) + 600
            ),
        )

    def test_secret_and_audience_cache(self):
        r = self.w.exchange(self.job)
        self.assertEqual(r["rows"], [[1]])
        self.assertEqual(r["ts"], "2026-01-02T03:04:05.001Z")
        form = urllib.parse.parse_qs(base64.b64decode(r["auth"]).decode())
        self.assertEqual(form["client_secret"], ["fake +/=&"])
        self.assertEqual(self.w.exchange(self.job)["calls"], 1)
        j = dict(
            self.job,
            api=LOG,
            url=LOG + "/v1/workspaces/" + T + "/query",
            body={"query": "example | take 1"},
        )
        r = self.w.exchange(j)
        self.assertEqual(r["calls"], 2)
        self.assertEqual(json.loads(base64.b64decode(r["body"])), j["body"])
        self.assertEqual(
            urllib.parse.parse_qs(base64.b64decode(r["auth"]).decode())["scope"],
            [LOG + "/.default"],
        )
        for url, code in [
            (GRAPH + ".invalid/test", "scope"),
            (GRAPH + "/v1.0/auditLogs/signIns?bad", "429"),
            (GRAPH + "/v1.0/auditLogs/signIns?partial", "partial"),
        ]:
            with self.assertRaisesRegex(SourceError, code):
                self.w.exchange(dict(self.job, url=url))

    def test_certificate(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = dt.datetime.now(dt.timezone.utc)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "synthetic")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        pfx = pkcs12.serialize_key_and_certificates(
            b"test",
            key,
            cert,
            None,
            serialization.BestAvailableEncryption(b"test-pass"),
        )
        self.job["app"] = dict(
            id=T,
            mode="certificate",
            password="test-pass",
            pfx=base64.b64encode(pfx).decode(),
            expires=int(time.time()) + 600,
        )
        r = self.w.exchange(self.job)
        form = urllib.parse.parse_qs(base64.b64decode(r["auth"]).decode())
        a, b, sig = form["client_assertion"][0].split(".")
        self.assertEqual(
            json.loads(decode(b))["aud"],
            f"https://login.microsoftonline.com/{T}/oauth2/v2.0/token",
        )
        self.assertEqual(
            decode(json.loads(decode(a))["x5t#S256"]), cert.fingerprint(hashes.SHA256())
        )
        key.public_key().verify(
            decode(sig),
            (a + "." + b).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )

    def test_inventory_and_sentinel_scope(self):
        arm = "https://management.azure.com"
        path = (
            "/subscriptions/"
            + T
            + "/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/site/providers/Microsoft.SecurityInsights/incidents"
        )
        for resource, body in [
            ("/subscriptions/" + T + "?api-version=2022-12-01", None),
            (
                "/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01",
                {"query": "Resources | project id", "subscriptions": [T]},
            ),
            (path + "?api-version=2025-09-01", None),
        ]:
            result = self.w.exchange(
                dict(self.job, api=arm, url=arm + resource, body=body)
            )
            self.assertEqual(result["calls"], 1)
        for url in (
            arm + path + "/bogus",
            arm + "/subscriptions",
            arm + "@other.invalid/",
        ):
            with self.assertRaisesRegex(SourceError, "scope"):
                self.w.exchange(dict(self.job, api=arm, url=url))
        with self.assertRaisesRegex(SourceError, "expired"):
            self.w.exchange(dict(self.job, app=dict(self.job["app"], expires=0)))
