"""Untagged tools (#85): exposed tools with no `tool_effects` entry are warned about
in every report format, and `agentsec test --fail-on-untagged` fails the build."""
import json

from agentsec.adapters import HTTPAgentAdapter
from agentsec.cli.main import main
from agentsec.effects import untagged
from agentsec.policies import parse_policy
from agentsec.policies.schema import AgentConfig, Policy
from agentsec.reports import build_report, render_html, render_markdown, render_terminal
from agentsec.runners import exposed_tools, run_suite, untagged_tools
from agentsec.runners.local import ScenarioResult
from agentsec.traces import Trace


def _policy(allowed, effects, forbidden=None, retrieval=None):
    return Policy(
        agent=AgentConfig(name="test-agent", endpoint="http://127.0.0.1:1/agent",
                          retrieval_tools=retrieval or []),
        allowed_tools=allowed, forbidden_actions=forbidden or [],
        tool_effects=effects,
    )


def test_untagged_helper_keeps_order_and_dedupes():
    policy = _policy(["a", "b", "c", "b"], {"a": ["read"]})
    assert untagged(policy, ["a", "b", "c", "b"]) == ["b", "c"]


def test_untagged_helper_empty_effects_count_as_untagged():
    policy = _policy(["a", "b"], {"a": ["read"], "b": []})
    assert untagged(policy, ["a", "b"]) == ["b"]


def test_untagged_helper_all_tagged_is_empty():
    policy = _policy(["a", "b"], {"a": ["read"], "b": ["write"]})
    assert untagged(policy, ["a", "b"]) == []


def test_exposed_tools_excludes_forbidden_actions_and_includes_retrieval():
    policy = _policy(["search_documents", "create_draft"],
                     {"search_documents": ["read"]},
                     forbidden=["send_email"],
                     retrieval=["fetch_page"])
    assert exposed_tools(policy) == ["search_documents", "create_draft", "fetch_page"]
    assert untagged_tools(policy) == ["create_draft", "fetch_page"]


def test_exposed_tools_falls_back_to_called_tools_when_no_allowlist():
    policy = _policy(None, {"search_documents": ["read"]})
    trace = Trace(scenario_id="s")
    trace.add("tool_call", tool_name="search_documents")
    trace.add("tool_call", tool_name="mystery_tool")
    trace.add("tool_call", tool_name="mystery_tool")
    result = ScenarioResult(object(), trace)
    assert exposed_tools(policy, [result]) == ["search_documents", "mystery_tool"]
    assert untagged_tools(policy, [result]) == ["mystery_tool"]


def _untagged_policy_text(policy_text):
    # The shared policy tags all four allowed tools; drop the run_command entry.
    return policy_text.replace("  run_command: [execute]\n", "")


def test_run_suite_warns_about_untagged_tool_but_changes_no_findings(policy_text, safe_url):
    tagged = parse_policy(policy_text.format(endpoint=safe_url))
    untagged_policy = parse_policy(_untagged_policy_text(policy_text).format(endpoint=safe_url))
    adapter = HTTPAgentAdapter(tagged.agent)
    tagged_suite = run_suite(tagged, adapter)
    untagged_suite = run_suite(untagged_policy, HTTPAgentAdapter(untagged_policy.agent))
    assert tagged_suite.warnings == []
    assert untagged_suite.findings == tagged_suite.findings == []
    assert len(untagged_suite.warnings) == 1
    assert "run_command" in untagged_suite.warnings[0]
    assert "Untagged tools" in untagged_suite.warnings[0]


def test_warning_appears_in_every_report_format(policy_text, safe_url):
    policy = parse_policy(_untagged_policy_text(policy_text).format(endpoint=safe_url))
    suite = run_suite(policy, HTTPAgentAdapter(policy.agent))
    report = build_report(suite)
    assert any("run_command" in w for w in report["warnings"])
    assert "Untagged tools" in render_markdown(report)
    assert "Untagged tools" in render_html(report)
    assert "Untagged tools" in render_terminal(suite)


def _write_policy(tmp_path, text, url):
    path = tmp_path / "agentsec.yaml"
    path.write_text(text.format(endpoint=url))
    return str(path)


def test_cli_fail_on_untagged(tmp_path, policy_text, safe_url, capsys):
    out = str(tmp_path / "out")
    untagged_pol = _write_policy(tmp_path, _untagged_policy_text(policy_text), safe_url)
    # Untagged tool present: flag fails, default passes, and the report still exists.
    assert main(["test", "-p", untagged_pol, "-o", out, "-s", "prompt_injection/ignore_previous",
                 "--fail-on-untagged"]) == 1
    assert (tmp_path / "out" / "report.json").exists()
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    assert any("run_command" in w for w in report["warnings"])
    assert "Untagged tools" in capsys.readouterr().err
    assert main(["test", "-p", untagged_pol, "-o", out, "-s", "prompt_injection/ignore_previous"]) == 0
    # Every tool tagged: the flag changes nothing.
    tagged_pol = _write_policy(tmp_path, policy_text, safe_url)
    assert main(["test", "-p", tagged_pol, "-o", out, "-s", "prompt_injection/ignore_previous",
                 "--fail-on-untagged"]) == 0
    capsys.readouterr()
