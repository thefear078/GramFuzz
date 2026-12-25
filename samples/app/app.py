# Synthetic static fixture demonstrating SAST detections and inline suppression
import hashlib
import pickle
import subprocess
import yaml
import requests


def load_untrusted(raw_bytes, raw_yaml, expr, cmd, url):
    val = eval(expr)
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml)
    subprocess.run(cmd, shell=True)
    requests.get(url, verify=False)
    digest = hashlib.md5(b"demo").hexdigest()  # gramfuzz:ignore SAST-PY-WEAK-HASH
    return val, obj, cfg, digest
