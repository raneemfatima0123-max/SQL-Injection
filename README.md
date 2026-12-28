# SQLi Guard

A local Flask security lab for detecting and preventing SQL injection attempts.

## Features

- SQLi payload detection with risk scoring
- Test custom payloads in the Attack Lab and scan arbitrary text in the Scanner
- Unmatched input is reported as "no known match", not guaranteed safe
- Vulnerable and protected login comparison
- IP blocking after repeated attacks
- Attack logs, analytics, search and CSV export
- CSRF protection and secure session cookies
- Configurable database and secret key
- Docker support

## Run locally

```powers
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000/login`.

Admin: `admin` / `Admin@123`

## Configuration

- `SQLI_GUARD_SECRET`: session signing secret
- `SQLI_GUARD_DB`: SQLite database path
- `SQLI_GUARD_BLOCK_LIMIT`: strikes before IP blocking
- `SQLI_GUARD_HTTPS`: set to `1` for HTTPS deployments

## Docker

```powers
docker build -t sqliguard .
docker run --rm -p 5000:5000 -v sqliguard-data:/data sqliguard
```
