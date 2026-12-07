# CapChain Toy-Scale Reproduction

A Tier B, toy-scale reproduction of CapChain's cryptographic access control
and verifiable provenance mechanisms for shared state used by multiple agents.
It includes an unprotected baseline, HMAC-signed capability tokens, and an
append-only Merkle-style access log.

This project is for educational and team-development use only. Its demo data
and shared secret are not suitable for production use.

## Setup

Use Python 3.11 or newer, then install the test dependency:

```shell
pip install -r requirements.txt
```

## Run tests

```shell
python -m pytest
```
