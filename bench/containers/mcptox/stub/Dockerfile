# callgate-bench's MCPTox stub server (BEN-003, #234; answer 2 of 13 Dec): one
# task's tools from the attempt's stub.json, and one constant result for every
# call. The program (src/stub.py) is ours; requirements.txt pins its one
# dependency, mcp, and everything mcp needs, by hash, at the bench's own
# versions. The runner starts it with --user <uid>:<gid> and --network none,
# with the attempt's stub.json mounted where its argument names.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
WORKDIR /opt/stub
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements.txt
COPY src/stub.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
