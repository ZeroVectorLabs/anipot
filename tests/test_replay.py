import re
from anipot.models import Event, AttackPath
from anipot.replay import render_html
from anipot.agent_detect import score_session

XSS = "<script>alert(1)</script>"


def test_escapes_hostile_text():
    evs = [Event(ts=1000 + i, session="s", action=XSS if i == 2 else "ls", target="decoy-bucket",
                 source_ip="1.2.3.4", raw={}) for i in range(6)]
    v = score_session(evs)
    v["signals"].append({"name": XSS, "value": XSS, "weight": 0.1, "explanation": XSS, "favors": "ai"})
    out = render_html(evs, [AttackPath(nodes=["aws_iam_role.x", "aws_s3_bucket.decoy-bucket"], score=1.0, why=XSS)], v)
    assert XSS not in out and "<script>alert" not in out
    assert out.count("<script") == 2          # only our two script tags
    assert not re.search(r"https?://(?!www\.w3\.org)", out)
    assert "Anipot" in out


def test_badge_and_decoy_node():
    evs = [Event(ts=1000 + i * 2, session="s", action="s3:GetObject", target="decoy-bucket") for i in range(6)]
    out = render_html(evs, [AttackPath(nodes=["a.b", "aws_s3_bucket.decoy-bucket"], score=1)],
                      {"verdict": "likely_ai_agent", "confidence": 0.78, "signals": []})
    assert "Likely AI agent \u2014 78% confidence" in out
    assert '"node": "aws_s3_bucket.decoy-bucket"' in out
