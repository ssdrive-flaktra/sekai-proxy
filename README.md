# sekai proxy for ios devices

## run
```sh
pip install -r requirements.txt
PUBLIC_API_DOMAIN=n-production-game-api.sekai-en.com \
  uvicorn proxy:app --host 0.0.0.0 --port 8000 --proxy-headers
```

you'll need a patched client, guide for that soon or contact me on discord if you need it rn (`ssdrive`)