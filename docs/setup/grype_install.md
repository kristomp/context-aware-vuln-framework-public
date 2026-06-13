# Grype Install Note

Grype is the SBOM-to-vulnerability mapping tool used by the pipeline.

## Windows

1. Download the latest release from the Grype GitHub releases page.
2. Extract the archive to a folder on your machine.
3. Add that folder to `PATH`.
4. Verify the installation with:

```powershell
grype version
```

## Linux

Use the official installation instructions for your distribution, or the
installer from Anchore:

```bash
curl -sSfL https://get.anchore.io/grype | sh
```

Then verify the install:

```bash
grype version
```

## Why it is used

In this thesis, Grype is used to extract vulnerability matches from SPDX SBOM
inputs. The pipeline then normalizes the resulting component-vulnerability
pairs and combines them with additional signals during enrichment.

