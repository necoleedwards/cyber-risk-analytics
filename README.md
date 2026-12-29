# Cyber risk analytics — reproducible portfolio demonstrations

**Scope:** Three AI-assisted learning prototypes derived from themes covered in Capella IT4803, IT4250, IT4535 and IT4738. Every event, financial figure and transaction is fictional/synthetic. No real customer, employer, insurer, bank or patient data was used. None is a production system, actual claim or independent professional cybersecurity assessment.

## Reproduce
Create a fresh Python environment; install requirements, then run:
```sh
python -m pip install -r requirements.txt
python analyze.py
```
The script regenerates all CSVs and results.json with fixed random seeds. Exact reported model results reflect the pinned environment; versions or platform changes can affect them. Use the CSVs as an offline review sample. No external network access, scanning, log collection or live account credentials are needed.

## 1 — Cyber incident investigation and loss analysis
Fictional ransomware-like disruption scenario, six evidence records, four days of revenues and extra expenses. Distinguish reported symptoms, confirmed service disruption and unverified attribution. Calculate revenue shortfall, subtract a clearly assumed 35% avoided variable expense rate, and report a contribution-shortfall estimate separately from illustrative extra expense. This is not actual coverage or a payable loss; confirm policy, period, waiting period, evidence, expenses, limits and exclusions before any coverage assessment.

Review: incident_timeline.csv, incident_financial.csv, results.json.
Exercise: reconcile the daily rows, change avoided expense assumption to 20% or 50%, and explain what records would substantiate revenue and expenses.

## 2 — SOC authentication monitoring
Generate routine authentication events and deliberately labeled suspicious and benign clusters; use SQLite to group Windows-style Event IDs 4624/4625 into UTC 15-minute buckets for the same account/source. Flag 5+ failures or 3+ for privileged accounts. Labels are synthetic ground truth and are excluded from detection. Evaluate alerts as account/source/window groups. A legitimate reset produces a false positive, and a below-threshold scenario is missed. Real log retention, timezone, identity correlation and threshold selection would require additional work. The example is passive and offline.

Review: auth_events.csv, detection.sql, soc_alerts.csv.
Exercise: adjust the threshold, rerun evaluation, explain the precision/recall tradeoff and propose a triage checklist.

## 3 — Fraud risk analytics
Generate 5,000 synthetic transactions with six features. A probabilistic simulation creates labels (not actual fraud determinations). Split into independent training/validation/test sets, select threshold only on validation using F1, evaluate random forest on the untouched test set with precision, recall, F1, ROC AUC and a confusion matrix. A majority-class baseline achieves high accuracy simply because fraudulent labels are uncommon; accuracy alone is misleading. Feature importance describes this model, not causation. Low precision and recall indicate the model is not fit for automatic decisions. Any score is only a human-review prioritization experiment.

Review: synthetic_transactions.csv, results.json.
Exercise: compare a simple baseline and alternative thresholds, check errors, and explain the costs of false positives/negative outcomes and limitations of synthetic training labels.

## Interview preparation
Be ready to explain the problem and evidence, reproduce the scripts, modify a parameter, interpret the displayed metrics and distinguish the academic foundations from this AI-assisted portfolio prototype.
