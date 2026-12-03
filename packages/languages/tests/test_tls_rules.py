"""TLS certificate verification turned off in application code (#195)."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus_languages import scan_directory
from argus_languages.models import Severity
from argus_languages.rules_loader import RULE_FILES, load_rules_from_files

IDS = {r.id for r in load_rules_from_files(("tls.yaml",))}


def found(tmp_path: Path, name: str, code: str) -> set[str]:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code + "\n")
    return {f.rule_id for f in scan_directory(tmp_path).findings if f.rule_id in IDS}


def test_pack_registered() -> None:
    assert "tls.yaml" in RULE_FILES
    assert all(r.fix_guidance for r in load_rules_from_files(("tls.yaml",)))


@pytest.mark.parametrize(
    ("name", "code", "rule"),
    [
        # Python
        ("client.py", "requests.get(url, verify=False)", "py-tls-verify-disabled"),
        ("client.py", "client = httpx.Client(verify=False)", "py-tls-verify-disabled"),
        ("client.py", "session.verify = False", "py-tls-verify-disabled"),
        ("client.py", "ctx = ssl._create_unverified_context()", "py-ssl-unverified-context"),
        ("client.py", "ctx.verify_mode = ssl.CERT_NONE", "py-ssl-unverified-context"),
        ("client.py", "ctx.check_hostname = False", "py-ssl-unverified-context"),
        (
            "client.py",
            'pool = urllib3.PoolManager(cert_reqs="CERT_NONE")',
            "py-ssl-unverified-context",
        ),
        # Node
        (
            "api.js",
            "const agent = new https.Agent({ rejectUnauthorized: false });",
            "js-tls-reject-unauthorized-off",
        ),
        (
            "api.ts",
            'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
            "js-tls-reject-unauthorized-off",
        ),
        (
            "api.ts",
            "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';",
            "js-tls-reject-unauthorized-off",
        ),
        # Java / Kotlin
        (
            "Http.java",
            "builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);",
            "java-trust-all-hostnames",
        ),
        (
            "Http.java",
            "sslBuilder.loadTrustMaterial(null, new TrustAllStrategy());",
            "java-trust-all-hostnames",
        ),
        (
            "Http.java",
            "conn.setHostnameVerifier((hostname, session) -> true);",
            "java-trust-all-hostnames",
        ),
        ("Http.kt", "builder.hostnameVerifier { _, _ -> true }", "java-trust-all-hostnames"),
        (
            "TrustAll.java",
            "class TrustAll implements X509TrustManager {\n"
            "    public void checkServerTrusted(X509Certificate[] chain, String authType)\n"
            "            throws CertificateException {\n"
            "    }\n"
            "}",
            "java-trust-all-manager",
        ),
        (
            "Verifier.java",
            "public boolean verify(String hostname, SSLSession session) {\n    return true;\n}",
            "java-trust-all-manager",
        ),
        (
            "TrustAll.kt",
            "override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}",
            "java-trust-all-manager",
        ),
        # C#
        (
            "Client.cs",
            "handler.ServerCertificateCustomValidationCallback = "
            "(msg, cert, chain, errors) => true;",
            "csharp-tls-validation-off",
        ),
        (
            "Client.cs",
            "handler.ServerCertificateCustomValidationCallback = "
            "HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
            "csharp-tls-validation-off",
        ),
        (
            "Legacy.cs",
            "ServicePointManager.ServerCertificateValidationCallback += delegate { return true; };",
            "csharp-tls-validation-off",
        ),
        # PHP
        (
            "api.php",
            "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);",
            "php-tls-verify-disabled",
        ),
        (
            "api.php",
            "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);",
            "php-tls-verify-disabled",
        ),
        (
            "api.php",
            "<?php $res = $client->request('GET', $url, ['verify' => false]);",
            "php-tls-verify-disabled",
        ),
        (
            "api.php",
            "<?php $res = Http::withOptions(['verify' => false])->get($url);",
            "php-tls-verify-disabled",
        ),
        ("api.php", "<?php $res = Http::withoutVerifying()->get($url);", "php-tls-verify-disabled"),
        ("api.php", "<?php $client = new Client(['verify' => false]);", "php-tls-verify-disabled"),
        (
            "api.php",
            "<?php $ctx = stream_context_create(['ssl' => ['verify_peer' => false]]);",
            "php-tls-verify-disabled",
        ),
        # Ruby
        ("api.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "ruby-tls-verify-none"),
        ("api.rb", "conn = Faraday.new(url, ssl: { verify: false })", "ruby-tls-verify-none"),
    ],
)
def test_flags_disabled_verification(tmp_path: Path, name: str, code: str, rule: str) -> None:
    assert rule in found(tmp_path, name, code)


@pytest.mark.parametrize(
    ("name", "code"),
    [
        # Python: verification on, or a CA bundle from config (#195 review)
        ("client.py", "requests.get(url, verify=True)"),
        ("client.py", 'requests.get(url, verify=os.environ["CA_BUNDLE"])'),
        ("client.py", 'requests.get(url, verify="/etc/ssl/certs/internal-ca.pem")'),
        ("client.py", "ctx = ssl.create_default_context()"),
        ("client.py", "if ctx.verify_mode == ssl.CERT_NONE:"),
        ("client.py", "claims = jwt.decode(token, verify=False)"),  # JWT, covered by auth-jwt.yaml
        ("client.py", "# requests.get(url, verify=False)"),
        ("wheel.py", "def __init__(self, filename=None, sign=False, verify=False):"),
        ("server.py", "ssl_cert_reqs: int = ssl.CERT_NONE,"),  # server: no client certs
        ("server.py", "config = Config(app, ssl_cert_reqs=ssl.CERT_NONE)"),
        # Node
        ("api.js", "const agent = new https.Agent({ rejectUnauthorized: true, ca });"),
        ("api.ts", 'if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") warn();'),
        # Java / Kotlin
        ("Http.java", "import org.apache.http.conn.ssl.NoopHostnameVerifier;"),
        (
            "Http.java",
            "conn.setHostnameVerifier((hostname, session) -> allowed.contains(hostname));",
        ),
        (
            "Pinned.java",
            "public void checkServerTrusted(X509Certificate[] chain, String authType)\n"
            "        throws CertificateException {\n"
            "    delegate.checkServerTrusted(chain, authType);\n"
            "}",
        ),
        # C#
        (
            "Client.cs",
            "handler.ServerCertificateCustomValidationCallback = "
            "(msg, cert, chain, errors) => errors == SslPolicyErrors.None;",
        ),
        # PHP
        ("api.php", "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"),
        ("api.php", "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);"),
        ("web.php", "<?php Auth::routes(['verify' => false]);"),  # email verification
        ("api.php", "<?php $client = new Client(['verify' => '/etc/ssl/ca.pem']);"),
        # Ruby
        ("api.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_PEER"),
        ("api.rb", "raise 'insecure' if http.verify_mode == OpenSSL::SSL::VERIFY_NONE"),
    ],
)
def test_ignores_safe_code(tmp_path: Path, name: str, code: str) -> None:
    assert found(tmp_path, name, code) == set()


def _severity(tmp_path: Path, name: str, code: str) -> Severity:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code + "\n")
    (finding,) = [f for f in scan_directory(tmp_path).findings if f.rule_id in IDS]
    return finding.severity


def test_scripts_stay_high(tmp_path: Path) -> None:
    # Deploy and maintenance scripts often talk to production (#195 review).
    assert (
        _severity(tmp_path, "scripts/deploy.py", "requests.post(url, verify=False)")
        == Severity.HIGH
    )


def test_tests_are_downgraded(tmp_path: Path) -> None:
    assert (
        _severity(tmp_path, "tests/test_client.py", "requests.get(url, verify=False)")
        == Severity.MEDIUM
    )
