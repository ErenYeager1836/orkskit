# Demo

`docs/demo.gif` is a real run of `demo.sh` against the local demo issuer, rendered with `termgif.py` (needs Pillow).

```sh
pip install orkskit uvicorn
orks serve-demo --port 8089 &
mkdir /tmp/app && python path/to/termgif.py path/to/demo.sh demo.gif --cwd /tmp/app --cols 104 --rows 22
```
