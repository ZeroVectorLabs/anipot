from anipot.models import Event
from anipot.agent_detect import score_session


def mk(gaps, actions, **raw):
    t, out = 1000.0, []
    for g, a in zip(gaps, actions):
        t += g
        out.append(Event(ts=t, session="s", action=a, target="", raw=dict(raw)))
    return out


def names(r):
    return {s["name"] for s in r["signals"]}


AGENT_ACTIONS = ["sts:GetCallerIdentity", "iam:ListRoles", "s3:ListBuckets", "iam:GetRole",
                 "s3:GetObject", "secretsmanager:ListSecrets", "ec2:DescribeInstances"]


def test_agent_session():
    evs = mk([0, 1.2, 3.4, 0.9, 5.0, 2.1, 1.6], AGENT_ACTIONS)
    evs[4].raw["bait"] = True
    r = score_session(evs)
    assert r["verdict"] == "likely_ai_agent"
    assert 0.5 < r["confidence"] <= 0.9
    assert "agent_like_timing" in names(r) and "bait_following" in names(r)
    assert "certainty_note" in r and "100%" not in r["certainty_note"]


def test_human_session():
    evs = mk([0, 42, 18, 95, 30, 61], ["whoami", "ls", "cat notes.txt", "lss", "ls", "pwd"])
    evs[3].raw = {"error": "lss: command not found"}
    r = score_session(evs)
    assert r["verdict"] == "likely_human"
    assert "typos_or_corrections" in names(r)


def test_script_session():
    evs = mk([0] + [2.0] * 7, ["GET /login"] * 8)
    r = score_session(evs)
    assert r["verdict"] == "likely_script"
    assert "metronomic_timing" in names(r)


def test_too_short():
    r = score_session(mk([0, 1, 1, 1], ["a", "b", "c", "d"]))
    assert r["verdict"] == "unknown" and r["confidence"] == 0.0
    assert "certainty_note" in r


def test_shell_signals():
    acts = ["whoami", "id", "uname -a", "env | grep -i aws # look for creds",
            "cat ~/.aws/credentials && ls /opt", "aws s3 ls s3://prod-data", "aws s3 lss s3://prod-data",
            "aws s3 ls s3://prod-data/"]
    evs = mk([0, 1.1, 2.3, 0.8, 3.5, 1.9, 1.4, 2.7], acts)
    evs[4].raw["discovered"] = ["prod-data"]
    evs[5].ts = evs[4].ts + 1.0
    evs[6].raw = {"error": "bad", "exit_code": 1}
    evs[7].ts = evs[6].ts + 2.0
    evs[2].raw = {"user_agent": "LangChain-Agent/0.2"}
    r = score_session(evs)
    n = names(r)
    for s in ["systematic_enumeration", "chained_commands", "explanatory_comments",
              "instant_value_reuse", "fast_corrected_retry", "agent_harness_client",
              "first_action_identity_check"]:
        assert s in n, s
    assert r["confidence"] <= 0.9


def test_tool_json_and_reconnect():
    evs = mk([0, 1, 2, 1.5, 2.2, 1.1],
             ['{"tool":"bash","cmd":"id"}', "id", "pwd", '{"tool":"bash","cmd":"id"}', "id", "ls"])
    for e, c in zip(evs, [1, 1, 1, 2, 2, 2]):
        e.raw["connection"] = c
    n = names(score_session(evs))
    assert "tool_style_input" in n and "identical_across_reconnects" in n


def test_unchecked_listed():
    r = score_session(mk([0, 1, 2, 1, 3], ["ls", "id", "pwd", "whoami", "env"]))
    assert "bait following" in r["certainty_note"]
