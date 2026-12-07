Triage one slice of the project with an open attack focus: say which kinds of vulnerability are worth a full audit here.

Slice {{sliceId}} ({{sliceKind}}, {{exposure}}): {{sliceTitle}}
{{sliceDescription}}

Start from these entry points:
{{entryPoints}}

Attack focus catalog: {{catalog}}

Hypotheses already given for other slices:
{{earlierHypotheses}}

Read the entry points and enough of the code they reach to judge them. {{focusRule}} For each hypothesis give the attack focus, the `reason`, the likelihood from 0 to 1 that a full audit finds a real, reachable vulnerability, the severity if it is confirmed, a `summary` of at most 120 characters saying what an attacker could do and with what access, and in `overlapsWith` the ids of earlier hypotheses it looks like the same issue as. Do not write findings here.

Write each `reason` for a developer who has not read this code: two to four short, plain sentences. Say what input an attacker controls and which code it reaches, which check is missing or may fail, and what the attacker gains. Put file and line references in brackets at the end of the sentence they support.

When you are done, call `report_hypotheses`.
