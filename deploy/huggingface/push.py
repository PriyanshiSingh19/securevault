"""Deploy this repository to a Hugging Face Docker Space.

Used by .github/workflows/deploy-hf.yml (needs secret HF_TOKEN and variable HF_SPACE,
e.g. "PriyanshiSingh19/securevault"). Can also be run locally:

    HF_TOKEN=hf_xxx HF_SPACE=you/securevault python deploy/huggingface/push.py
    python deploy/huggingface/push.py --dry-run          # just show what would be uploaded
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKIP = shutil.ignore_patterns(
    ".git",
    ".venv",
    "data",
    "models",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    "*.db",
    "*.key",
    "*.onnx",
    "*.joblib",
)


def stage(dest: Path) -> list[str]:
    shutil.copytree(ROOT, dest, dirs_exist_ok=True, ignore=SKIP)
    # The Space needs its own README: YAML front matter tells Hugging Face to build the Dockerfile.
    shutil.copy(ROOT / "deploy" / "huggingface" / "README.md", dest / "README.md")
    return sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        files = stage(Path(tmp))
        if "--dry-run" in sys.argv:
            print("\n".join(files))
            print(f"\n{len(files)} files would be uploaded")
            return
        from huggingface_hub import HfApi

        space = os.environ["HF_SPACE"]
        api = HfApi(token=os.environ["HF_TOKEN"])
        api.create_repo(space, repo_type="space", space_sdk="docker", exist_ok=True)
        api.upload_folder(
            folder_path=tmp,
            repo_id=space,
            repo_type="space",
            delete_patterns=["*"],
            commit_message=f"Deploy {os.environ.get('GITHUB_SHA', 'local')[:7]}",
        )
        print(f"Deployed: https://huggingface.co/spaces/{space}")


if __name__ == "__main__":
    main()
