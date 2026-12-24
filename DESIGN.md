# Anipot MVP design

Point Anipot at a folder of Terraform. It finds weak spots, works out likely attack paths, and
generates decoy Terraform placed on those paths. A second layer scores whether an attacker looks
like an AI agent, and a static HTML report replays the session.

## Pipeline
folder -> parser.parse_folder -> Graph -> ranker.analyze -> (findings, paths)
       -> ranker.plan_decoys -> [DecoySpec] -> decoys.render -> Terraform text (+ validation)
events -> agent_detect.score_session -> verdict ; replay.render_html -> report.html

## Modules (one owner each, one file each; shared types live in anipot/models.py)
- anipot/parser.py   parse_folder(path) -> Graph. Uses python-hcl2. Builds assets and edges
                     (role assumes role, instance uses profile, policy grants s3 read, SG exposure).
- anipot/ranker.py   analyze(graph) -> (List[Finding], List[AttackPath]);
                     plan_decoys(graph, paths, budget=5) -> List[DecoySpec].
- anipot/decoys.py   render(specs, graph) -> str (Terraform); validate(tf_text) -> (ok, msg);
                     names_style(graph) -> naming prefix inferred from existing assets.
                     Optional LLM naming hook; MUST work with no API key (template fallback).
- anipot/agent_detect.py + anipot/replay.py
                     score_session(events) -> dict(verdict, confidence, signals);
                     render_html(events, paths, verdict) -> str (single self-contained HTML file).
- anipot/cli.py      `anipot scan <folder> [--out DIR]` orchestrates the pipeline (integrator).

## Safety rules (apply to every module)
- Read-only: never run terraform apply or contact the cloud. Output is text only.
- Decoys carry NO permissions beyond what the alert needs; no real secrets; no real ARNs.
- Generated Terraform goes to a file for human review. Nothing is deployed by Anipot in the MVP.
- Python 3.9, stdlib plus python-hcl2 only. Use `.venv/bin/python`.
