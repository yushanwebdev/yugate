# Pilot model map

Which model runs each step of a pilot run. The pilot reads this file at the start of every run and
delegates each step to the models listed. Edit a row to change the routing.

## Models

The models a row may name. `Name` is what the rows below use; `Provider and id` is what the
delegation tool is given.

| Name | Provider and id | Good for |
|---|---|---|
| opus | Anthropic, `claude-opus-5-5` | Judgement: outcomes, design choices, plans |
| sonnet | Anthropic, `claude-sonnet-5-5` | Writing code |
| haiku | Anthropic, `claude-haiku-5-5` | Fast, cheap reading and mechanical work |
| gpt | OpenAI, `gpt-6.2-sol`, always at high effort | A second vendor's judgement and code |
| gemini | Google, `gemini-4-neon`, always at high effort | A third vendor's judgement, long context |

## Steps

| # | Step | Skill | Models | Effort | If unreachable |
|---|---|---|---|---|---|
| 1 | Outcome: outcome, signal, criteria, needs | outcome | opus | high | gpt, high |
| 2 | Research: read the codebase, gather material for the four questions | deepen | haiku | low | sonnet, low |
| 3 | Plan: the choices and the Plan section | deepen | opus | high | gpt, high |
| 4 | Red team: attack the plan before code | deepen | gpt + gemini | high | whichever one is reachable |
| 5 | Build: the checks and the code, one slice per builder | build | sonnet | medium | gpt, high |
| 6 | Checks and docs: run the checks, mechanical edits, doc updates | build | haiku | low | sonnet, low |
| 7 | Review: the diff, in a fresh context | cross-review | gpt + gemini | high | whichever one is reachable |
| 8 | Release: readiness checks and the pull request | release | haiku | low | sonnet, low |

How to read a row:

- `a + b` means both models do the step separately, at the same time, without seeing each other's
  work. The pilot keeps every finding from either.
- `a, b` means one of them does it: the first that is reachable.
- Step 7 never uses a model from the same vendor as step 5. If that leaves none, the Review section
  says 'review was not independent' and the pilot raises it with the user.

## Limits

- Review rounds on one finding before it becomes a question for the user: 3
- Attempts at a failing check before it becomes a question for the user: 3
- Builders running at once: 2
