from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

PROCESS_TOKEN = "FakeProcessTokenAb12Cd34Ef56"
PROCESS_DB_PASSWORD = "FakeLedgerPw4242"

FAKE_SECRETS = (
    "ghp_" + "FAKEfake" * 4 + "9a2f",
    "FakeWarehousePw77",
    "AKIA" + "IOSFODNN7EXAMPLE",
    "wJalr" + "XUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab",
    "Fake-Jira-Pw-2026!",
    "FakeQueryKey0011223344",
    "FakeHeaderKey5566778899",
    "sk-proj-" + "FAKEfake0000FAKEfake1111FAKEfakeZ9y8",
    "eyJ" + "hbGciOiJub25lIn0.eyJzdWIiOiJmYWtlLWZpeHR1cmUifQ.ZmFrZXNpZw",
    "FakeTriageKey99887766554433",
    PROCESS_TOKEN,
    PROCESS_DB_PASSWORD,
)

CONFIG_SECRETS = FAKE_SECRETS[:-2]
