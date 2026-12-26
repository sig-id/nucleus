"""Check that each privilege invariant detects its intended policy error."""

from pathlib import Path
from subprocess import PIPE, STDOUT, run
from tempfile import TemporaryDirectory


source = Path("EngineAuthority.tla").read_text()
config = Path("EngineAuthority.cfg").read_text()
for invariant, guard, change in [
    ("LocalOnly", 'd => owner = "host"', "TRUE"),
    ("Hardened", r"~(policy \/ frozen)", "~policy"),
    ("NoLeak", "grant' = \"normal\"", "grant' = grant"),
]:
    assert source.count(guard) == 1, f"Update the {invariant} mutation"
    with TemporaryDirectory() as work:
        model = Path(work) / "EngineAuthority.tla"
        model.write_text(source.replace(guard, change))
        model.with_suffix(".cfg").write_text(config)
        result = run(["tlc", model.name], cwd=work, text=True, timeout=60,
                     stdout=PIPE, stderr=STDOUT)
        assert result.returncode != 0 and (
            f"Invariant {invariant} is violated" in result.stdout
        ), result.stdout
        print(f"EngineAuthority caught the {invariant} mutation")
