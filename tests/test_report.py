import json

import pytest

from skillaudit import __version__
from skillaudit.report import to_sarif
from skillaudit.scanner import Finding, SkillReport


@pytest.mark.parametrize(
    ("directory", "filename", "expected"),
    [
        (".", "SKILL.md", "SKILL.md"),
        ("/", "SKILL.md", "file:///SKILL.md"),
        ("skills/my skill", "scripts/notes #1%.md", "skills/my%20skill/scripts/notes%20%231%25.md"),
        ("/tmp/my skill", "SKILL.md", "file:///tmp/my%20skill/SKILL.md"),
        (r"C:\my skills\demo", "SKILL.md", "file:///C:/my%20skills/demo/SKILL.md"),
        ("github.com/example/repo@main", "my skill/SKILL.md",
         "github.com/example/repo%40main/my%20skill/SKILL.md"),
    ],
)
def test_sarif_serializes_artifact_uris(directory, filename, expected):
    finding = Finding("SA001", "Example", "high", "test", filename, 1, "", "Review")
    report = SkillReport("demo", directory, findings=[finding])
    run = json.loads(to_sarif([report]))["runs"][0]
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == expected
    assert location["region"]["startLine"] == 1


def test_sarif_identifies_the_installed_tool():
    driver = json.loads(to_sarif([]))["runs"][0]["tool"]["driver"]
    assert driver["informationUri"] == "https://github.com/DebugDyanmo/skillaudit"
    assert driver["version"] == __version__
