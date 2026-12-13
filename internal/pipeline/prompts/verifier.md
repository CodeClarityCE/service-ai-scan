Verify one finding another probe reported. Assume it is false until the code proves otherwise.

Finding {{findingId}} (attack focus: {{attackFocus}}):
{{finding}}

Read the code yourself: do not trust the finding's explanation, quotes or line numbers. Look for what would make it false: input that never reaches the sink, validation, escaping, parameterisation, an authentication or authorisation check, dead code, or code that only tests or tooling run.

Confirm it only if you can trace the whole path from attacker-controlled input to the sink in code you have read, and give every step of that source-to-sink path with its file and line. Otherwise refute it and say why. Give a `summary` of your verdict in one sentence of at most 25 words. Do not report new findings here.

When you confirm it, also give `advice` for the developer who will fix it, in plain words and one to three sentences each:

- `attacker`: who can do this and what they need first, such as a role, a token or an id they have to know;
- `impact`: what they can then read, change or break, and for whom;
- `fix`: what to change and where, based on the code you read. If the obvious fix, such as reusing a check that exists elsewhere, would leave part of the problem open, say so and say what is needed instead;
- `test`: an automated test that fails today and passes once it is fixed.

Leave `advice` out when you refute it.

When you are done, call `report_verdict`.
