# context-aware-vuln-framework
Master thesis repository for the thesis: *A Context-Aware Framework for Vulnerability Assessment in Large Systems*.

## Setup

Python version: 3.11+

Create and activate a virtual environment, then install the dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt


```

## Tooling

Grype is used in the enrichment stage. See `docs/setup/grype_install.md` for a
compact install note.

## Running the pipeline

Use the CLI with an explicit dataset key and mode:

```powershell
python -m src.pipeline run --config config/settings.yaml --dataset <dataset_key> --mode <mode>
```

Modes:

- `cvss_only`
- `full_no_context`
- `full_context`

Important mapping rule in `config/settings.yaml`:

- the same dataset key must map correctly in:
  - `paths.sboms.<dataset_key>`
  - `paths.grype.<dataset_key>`
  - and for `full_context`, `paths.context.<dataset_key>` (or the intended context variant key)

Evaluate outputs:

```powershell
python -m src.pipeline evaluate --config config/settings.yaml --dataset <dataset_key> --modes <comma_separated_modes> --eval-run-tag <tag>
```

Optional refresh flags for update checks:

- `--refresh-grype`
- `--refresh-kev`

## Public documentation

See the short public notes in `docs/`:

- `docs/doc_overview.md`: recommended entry point
- `docs/repo_overview.md`: pipeline and repository summary
- `docs/reproduction_note.md`: where the main outputs and datasets live
- `docs/evidence_map.md`: where the thesis evidence is stored

Additionally, all scripts include detailed comments to explain what they do and in relation to what other scripts.

