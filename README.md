# Rollout Triage
Offline evidence-first triage for failed Kubernetes deployments.

Rollout Triage reads a small, normalized JSON bundle, flags relevant symptoms, and points to matching configuration changes. It never connects to a cluster, sends data to an API, or runs commands from the input. All included examples are synthetic. Initial prototype; not a root-cause oracle.

## Try it
Requires Python 3.9+ (standard library only). On Windows substitute `py -X utf8` for `python3 -X utf8`.

```sh
python3 -X utf8 triage.py examples/image-pull.json
python3 -X utf8 triage.py examples/image-pull.json --format json
python3 -X utf8 -m unittest discover -s tests -v
```

The example shows an image-pull symptom, points to an image change, and ignores a different workload's scheduling incident. Human-readable reports are currently in Russian; JSON finding and confidence keys are stable within this prototype. The CLI does not ingest raw kubectl/Helm output yet.

## Input
Use the supplied example as the contract. `target` identifies one workload and revision and must match each relevant item. `events` uses known Kubernetes reasons, with an explicit probe type when applicable. `containers` accepts selected waiting/termination reasons, and `changes` accepts supported configuration field names and a boolean `changed`. Unknown and competing evidence can produce abstention or multiple signals. Do not include production secrets, customer logs, credentials, or kubeconfig.

## Feedback
If you tried this on a synthetic replay or a sanitized case, open an issue with the symptom, whether the next check helped, and what you had to do manually. Please do not attach real logs or identifiers. A small synthetic JSON example is enough. Feature requests for import formats are also welcome.
