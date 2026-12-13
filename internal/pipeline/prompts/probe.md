Audit one slice of the project for one attack focus.

Slice {{sliceId}} ({{sliceKind}}, {{exposure}}): {{sliceTitle}}
{{sliceDescription}}

Start from these entry points:
{{entryPoints}}

Attack focus: {{attackFocus}}
Attack focus catalog: {{catalog}}

Hypothesis {{hypothesisId}}: {{hypothesis}}
Pass {{pass}} of at most {{passMax}}. Findings so far in this scan:
{{earlierFindings}}

Read the entry points and the code they reach. Follow attacker-controlled input to where it is used. Report every vulnerability you find for this attack focus, including ones earlier passes reported if you confirm them, and look for any they missed. For each finding also give a `summary` of at most 120 characters saying what an attacker can do and with what access, a `confidence` of high, medium or low, and in `overlapsWith` the ids of findings above it looks like the same issue as. When you are done, call `report_findings`.
