# Lemmalog current-store fact audit — re-run (seed 20261221)

- store: `/home/agentuser/data/lemmalog/memory.snap`
- current facts: **28013**; sample: **100** (uniform, seed 20261221)
- sample rows refused by the br-gx5.180 gates: **1** `{'stale_slot_shape': 1}`
- full-store rows refused by the gates: **664** `{'stale_slot_shape': 12, 'attribution_commit_elsewhere': 25, 'stale_observation': 499, 'ui_fragment': 16, 'stale_external_state': 25, 'meta_key_bare': 17, 'bare_quantity': 14, 'transient_relation': 36, 'placeholder_object': 3, 'parse_loss': 9, 'bead_status_is_queryable': 7, 'secret_shaped': 1}`
- original 8 wrong facts still current: **0**

| original wrong fact | still current | gate reason |
|---|---|---|
| `tmp-guard --override--> tmp-guard ok why` | no | placeholder_object |
| `lemmalog-memory --history_hint_commit--> 8020c72` | no | attribution_commit_elsewhere |
| `swarm-runner --step_9--> commit and push` | no | attribution_step_out_of_range |
| `curator --stale_after--> 14d unused` | no | stale_slot_shape |
| `skills --over_50kb--> 18` | no | stale_observation |
| `ms --tracked--> 315` | no | stale_observation |
| `hermes prompt-size --skills_index--> 18058 B` | no | stale_observation |
| `Exceen/tempar --forks--> raing3/TempAR` | no | stale_external_state |
