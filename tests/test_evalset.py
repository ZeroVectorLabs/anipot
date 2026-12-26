from anipot.evalset import evaluate, generate
from anipot.agent_detect import score_session


def _by_name(seed=7, n=100):
    return {s["scenario"]: s for s in evaluate(n, seed)["scenarios"]}


def test_never_calls_a_human_or_script_an_ai_agent_on_any_seed():
    for seed in (1, 7, 13, 99):
        assert evaluate(100, seed)["false_ai_rate_on_non_ai"] <= 0.01


def test_catches_agents_that_show_agent_only_signs():
    for seed in (1, 7, 99):
        s = _by_name(seed)
        assert s["agent"]["correct"] >= 0.95 and s["agent_parallel"]["correct"] >= 0.95


def test_recognises_automated_tools():
    s = _by_name()
    assert s["script_brute"]["correct"] >= 0.95 and s["script_enum"]["correct"] >= 0.95


def test_an_agent_that_mimics_a_person_is_never_called_human_with_confidence():
    s = _by_name(n=200)["agent_evasive"]
    assert s["verdicts"].get("likely_human", 0) <= 0.02          # honest answer is "unknown", not a false "human"


def test_skilled_fast_operator_gets_unknown_not_a_false_accusation():
    v = _by_name()["fast_human"]["verdicts"]
    assert v.get("likely_ai_agent", 0) == 0 and v.get("unknown", 0) >= 0.95


def test_the_reason_for_unknown_is_explained_and_confidence_stays_capped():
    for name, _, events in generate(20):
        r = score_session(events)
        assert r["confidence"] <= 0.9
        if name == "fast_human":
            assert "fast, tidy human operator" in r["certainty_note"]


def test_generation_is_deterministic():
    a = [(n, len(e), e[0].action) for n, _, e in generate(5, 3)]
    b = [(n, len(e), e[0].action) for n, _, e in generate(5, 3)]
    assert a == b
