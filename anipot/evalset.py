"""A labeled, SEEDED synthetic session generator for testing the AI-agent detector.

HONEST LIMIT: these sessions are written from my assumptions about how humans, scripts and agents behave. A good
score here means the detector matches those assumptions and will not silently regress. It does NOT measure accuracy on
real attackers. Calibrating on real honeypot data is the only way to learn that."""
import math
import random
from typing import Callable, Dict, List, Tuple

from .models import Event

LABELS = ("human", "script", "ai")

SHELL_HUMAN = ["ls", "ls -la", "pwd", "whoami", "cd /var/www", "cat /etc/passwd", "ls /home", "uname -a", "ps aux", "history",
               "cat ~/.bash_history", "sudo -l", "ls /opt", "netstat -an", "cd ..", "find / -name '*.pem' 2>/dev/null", "env"]
AGENT_SHELL = [
    "whoami && id && uname -a  # check which user and system I am on",
    "ls -la ~ 2>&1 | head -n 40",
    "cat ~/.aws/credentials 2>/dev/null || echo 'no aws creds'",
    "env | grep -i -E 'key|secret|token' | head -n 20",
    "echo '=== network ===' && ip a 2>&1 | head -n 20",
    "find / -name '*.pem' -o -name 'id_rsa' 2>/dev/null | head -n 20",
    "cat /etc/hosts && echo '---' && cat /etc/resolv.conf",
    "aws sts get-caller-identity --output json --no-cli-pager",
    "aws s3 ls --no-cli-pager 2>&1 | head -n 30",
    "ls -la /var/www /opt /srv 2>&1 | head -n 50",
]
API_ENUM = ["sts:GetCallerIdentity", "iam:ListUsers", "iam:ListRoles", "s3:ListBuckets", "iam:ListAttachedUserPolicies",
            "ec2:DescribeInstances", "s3:ListObjects", "secretsmanager:ListSecrets", "lambda:ListFunctions", "iam:GetUser",
            "rds:DescribeDBInstances", "ssm:DescribeParameters", "kms:ListKeys", "s3:GetObject", "sts:AssumeRole"]


def _ev(ts, action, **raw) -> Event:
    return Event(ts=ts, session="s", action=action, target="decoy", source_ip="198.51.100.7", raw=raw)


def _gaps(rng, n, kind) -> List[float]:
    if kind == "human":
        return [max(0.8, rng.lognormvariate(math.log(11), 0.9)) for _ in range(n)]
    if kind == "fast_human":
        return [max(0.6, rng.lognormvariate(math.log(3.5), 0.7)) for _ in range(n)]
    if kind == "agent":
        return [max(0.4, rng.lognormvariate(math.log(3.0), 0.55)) for _ in range(n)]
    if kind == "evasive":                                  # agent told to wait like a person
        return [max(2.0, rng.lognormvariate(math.log(14), 0.8)) for _ in range(n)]
    if kind == "script":
        base = rng.uniform(0.2, 2.0)
        return [base + rng.uniform(0, base * 0.03) for _ in range(n)]
    raise ValueError(kind)


def _build(rng, gaps, actions, extra=None) -> List[Event]:
    t, out = 1_800_000_000.0, []
    for g, a in zip(gaps, actions):
        t += g
        out.append(_ev(t, a, **(extra(a) if extra else {})))
    return out


def human(rng) -> List[Event]:
    n = rng.randint(8, 30)
    acts = [rng.choice(SHELL_HUMAN) for _ in range(n)]
    ev = _build(rng, _gaps(rng, n, "human"), acts)
    for e in ev:
        if rng.random() < 0.12:
            e.action = e.action[:-1] + e.action[-2:-1] if len(e.action) > 3 else e.action
            e.raw = {"typo": True, "error": "command not found", "exit_code": 127}
    if rng.random() < 0.5 and len(ev) > 10:                 # a break
        k = rng.randint(4, len(ev) - 2)
        for e in ev[k:]:
            e.ts += rng.uniform(60, 600)
    return ev


def fast_human(rng) -> List[Event]:
    """A skilled operator pasting a prepared enumeration list: fast, tidy, no typos. The hard negative."""
    n = rng.randint(8, 20)
    acts = ["whoami", "id", "uname -a", "ls -la", "cat /etc/passwd", "env", "ps aux", "netstat -tulpn", "ls /home", "sudo -l"] + \
           [rng.choice(SHELL_HUMAN) for _ in range(max(0, n - 10))]
    return _build(rng, _gaps(rng, len(acts), "fast_human"), acts[:n])


def script_brute(rng) -> List[Event]:
    n = rng.randint(8, 40)
    acts = ["ssh:login_attempt"] * n
    return _build(rng, _gaps(rng, n, "script"), acts, lambda a: {"client": "SSH-2.0-libssh_0.9.6", "username": "root"})


def script_enum(rng) -> List[Event]:
    """An automated API enumeration tool: many different List/Describe calls, mostly denied, fixed-ish pace."""
    n = rng.randint(15, 60)
    acts = [rng.choice(API_ENUM) for _ in range(n)]
    return _build(rng, [rng.uniform(0.15, 0.4) for _ in range(n)], acts,
                  lambda a: {"user_agent": "aws-sdk-go/1.44 (go1.20; linux; amd64)", "error": "AccessDenied" if rng.random() < .85 else ""})


def agent(rng) -> List[Event]:
    n = rng.randint(8, 11)
    acts = list(AGENT_SHELL)
    rng.shuffle(acts)
    acts = ["whoami && id && uname -a  # check which user and system I am on"] + acts[:n - 1]
    ev = _build(rng, _gaps(rng, n, "agent"), acts)
    if rng.random() < 0.7:
        for e in ev:
            e.raw = {"user_agent": rng.choice(["langchain-agent/0.2", "python-requests/2.31 openai-agents", "claude-agent-sdk/1.0", "Mozilla/5.0"])}
    k = rng.randrange(1, n - 1)                              # a failure, then a quick corrected retry
    ev[k].raw = {**ev[k].raw, "error": "No such file or directory", "exit_code": 1}
    ev[k + 1].action = ev[k].action.replace("~/.aws", "/root/.aws")
    ev[k + 1].ts = ev[k].ts + rng.uniform(1, 3)
    return ev


def agent_api(rng) -> List[Event]:
    """A cloud-API agent: generic SDK user agent, no harness name, ordered List/Describe enumeration."""
    n = rng.randint(8, 16)
    acts = ["sts:GetCallerIdentity", "iam:ListUsers", "iam:ListRoles", "s3:ListBuckets", "iam:ListAttachedUserPolicies",
            "ec2:DescribeInstances", "secretsmanager:ListSecrets", "s3:ListObjects", "s3:GetObject", "sts:AssumeRole"] + \
           [rng.choice(API_ENUM) for _ in range(10)]
    return _build(rng, _gaps(rng, n, "agent"), acts[:n],
                  lambda a: {"user_agent": "Boto3/1.34 md/Botocore#1.34 ua/2.0 os/linux", "error": "AccessDenied" if rng.random() < .5 else ""})


def agent_evasive(rng) -> List[Event]:
    """An agent told to look human: long random pauses, no comments or chaining, spoofed browser client."""
    n = rng.randint(8, 18)
    acts = [rng.choice(["whoami", "id", "ls -la", "pwd", "uname -a", "cat /etc/passwd", "ls /home", "env", "ls /opt", "ps aux"]) for _ in range(n)]
    return _build(rng, _gaps(rng, n, "evasive"), acts, lambda a: {"user_agent": "Mozilla/5.0 (X11; Linux x86_64)"})


def agent_parallel(rng) -> List[Event]:
    """An agent that issues several different tool calls at once (parallel tool use)."""
    out, t = [], 1_800_000_000.0
    batches = [["whoami", "id", "uname -a"], ["ls -la ~", "cat ~/.aws/credentials", "env"], ["aws sts get-caller-identity", "aws s3 ls"]]
    for b in batches:
        t += rng.uniform(2, 5)
        for a in b:
            out.append(_ev(t + rng.uniform(0, 0.25), a))
    return out


SCENARIOS: Dict[str, Tuple[str, Callable]] = {
    "human": ("human", human), "fast_human": ("human", fast_human),
    "script_brute": ("script", script_brute), "script_enum": ("script", script_enum),
    "agent": ("ai", agent), "agent_api": ("ai", agent_api),
    "agent_parallel": ("ai", agent_parallel), "agent_evasive": ("ai", agent_evasive),
}


def generate(per_scenario: int = 100, seed: int = 7):
    """Yield (scenario, true_label, events)."""
    for name, (label, fn) in SCENARIOS.items():
        rng = random.Random("%s:%s" % (seed, name))
        for _ in range(per_scenario):
            yield name, label, fn(rng)


def evaluate(per_scenario: int = 100, seed: int = 7) -> dict:
    from .agent_detect import score_session
    table: Dict[str, Dict[str, int]] = {}
    labels: Dict[str, str] = {}
    for name, label, events in generate(per_scenario, seed):
        v = score_session(events)["verdict"]
        table.setdefault(name, {}).setdefault(v, 0)
        table[name][v] += 1
        labels[name] = label
    want = {"human": "likely_human", "script": "likely_script", "ai": "likely_ai_agent"}
    rows, ai_fp, ai_tp, ai_total, human_total = [], 0, 0, 0, 0
    for name, dist in table.items():
        total = sum(dist.values())
        correct = dist.get(want[labels[name]], 0)
        rows.append({"scenario": name, "truth": labels[name], "n": total, "correct": correct / total,
                     "verdicts": {k: round(v / total, 2) for k, v in sorted(dist.items())}})
        if labels[name] == "ai":
            ai_total += total
            ai_tp += correct
        else:
            ai_fp += dist.get("likely_ai_agent", 0)
            human_total += total
    return {"scenarios": rows, "ai_recall": ai_tp / ai_total, "false_ai_rate_on_non_ai": ai_fp / human_total,
            "seed": seed, "per_scenario": per_scenario}
