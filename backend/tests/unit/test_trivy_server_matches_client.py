import re
from pathlib import Path

import yaml

_BACKEND = Path(__file__).parents[2]
_DOCKERFILE = _BACKEND / "Dockerfile"
_CHART_VALUES = _BACKEND.parent / "helm" / "dependency-control" / "values.yaml"


# Trivy's client/server protocol breaks between minor versions (0.72, 0.75).
def test_the_trivy_server_runs_the_same_version_as_the_backend_client():
    client = re.search(r"^FROM ghcr\.io/aquasecurity/trivy:(\S+) AS trivy$", _DOCKERFILE.read_text(), re.MULTILINE)
    server = yaml.safe_load(_CHART_VALUES.read_text())["trivyServer"]["image"]["tag"]

    assert client is not None
    assert client.group(1) == server
