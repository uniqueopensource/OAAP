# OAAP SDKs

Both SDKs are development previews for local testing. Pin the gateway public key independently. Neither SDK is a security certification.

## TypeScript

Available on [npm](https://www.npmjs.com/package/@uniqueoss/oaap). Install the verified preview in a Node.js 20+ project:

```sh
npm install @uniqueoss/oaap@0.1.0-alpha.1
```

Alternatively, download the package from [GitHub Releases](https://github.com/uniqueopensource/OAAP/releases) and install it locally:

```sh
npm install ./uniqueoss-oaap-0.1.0-alpha.1.tgz
```

Import `AgentClient`, `AdminClient` and `verifyReceipt` from `@uniqueoss/oaap`. See [TypeScript guide](ts/README.md).

## Python

Download `uniqueossoaap-0.1.0a1-py3-none-any.whl` from the same release and install into a Python 3.11+ virtual environment:

```sh
python -m pip install ./uniqueossoaap-0.1.0a1-py3-none-any.whl
```

Import from `oaap_sdk`. See [Python guide](python/README.md).
