# ALL-5 · Demo and presentation runbook

## Who presents what (3–5 slides each, everyone presents their own work)

| Person | Slides | Topic |
|---|---|---|
| Lama | 1, 7, 16 | Opening, architecture, tools and plan |
| Omar | 2, 5, 6, 15 | Problem, research, existing solutions, ATT&CK vs Kill Chain |
| Malak | 3, 4, 17, 18, 19 | Aim, scope, evaluation, risks, conclusion |
| Habiba | 8, 9, 10, 11 | Datasets, AIT contents, features, dataset limits |
| Reem | 12, 13, 14 | Four agents, AIT and the agents, example scenario |

## Live demo (about 5 minutes, Lama drives)

1. **Malak:** load the saved model, replay one test network, and show alerts appearing (score + rule + IPs).
2. **Reem:** open `inc-0001` and show the linked alerts, the link reasons and the one weak link.
3. **Omar:** show the assessment, its reasons, and that every recommendation is advice only. On scenario 1, show both steps of the agreed severity policy: Medium on IDS evidence alone (`SEV-MULTISTAGE-WEAK`), then High on incident version 2 after the analyst's reviewed evidence (`SEV-MULTISTAGE-OBJECTIVE`). Scenario 2 stays Low throughout. Background: `docs/specs/4_response_agent.md`, "Scenario 1 severity decision".
4. **Lama:** open the report, click an evidence ID back to the alert, and approve or reject a recommendation.
5. **Habiba:** show the comparison table and the split by network.

**Backup plan:** if the live run fails, run the same steps on `fixtures/` (they always pass `check_contracts.py`) and say so.

## Questions to be ready for (answers are in the deck's speaker notes)

| Question | Who answers | Slide |
|---|---|---|
| Is this an ML project or an agents project? | Lama | 1 |
| Why not just use an existing SIEM? | Omar | 2 |
| How will you prove it works? | Malak | 3, 17 |
| What is actually new? | Omar | 6 |
| Isn't this just a pipeline of four functions? | Reem | 7, 12 |
| Won't the model just learn this one attack? | Habiba | 10 |
| **You kept IP addresses: doesn't the model memorise them?** | Habiba + Malak | 10, 11 |
| How do you stop coincidences becoming incidents? | Reem | 14 |
| How do you know a technique mapping is correct? | Omar | 15 |
| How do you prevent data leakage? | Habiba | 17 |
| What if the hybrid isn't better? | Malak | 17 |

For the IP question: IPs stay in the data so alerts can be linked by host and reports name the machines involved. They are **not** model inputs (`USE_IP_AS_MODEL_INPUT = False`). Show both rows of the slide 17 table: on unseen networks RF F1 is about the same with and without encoded IPs (0.862 vs 0.854), but with them the validation score is inflated (about 0.98 vs 0.64) because each AIT network has its own addresses. Slides 10 and 11 ("IPs are not used as features") are now correct as written; slide 17 must show both RF rows.

## Rehearsal checklist
- [ ] Full run-through with a timer
- [ ] Each person answers their questions once out loud
- [ ] Demo tested on the presentation laptop
- [ ] Slides 10, 11 and 17 match the final IP decision (IPs are context, not model inputs; slide 17 shows RF with and without IP inputs)
