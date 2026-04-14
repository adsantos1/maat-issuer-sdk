# Maat Issuer SDK

A lightweight Node.js SDK designed for institutions (Governments, Universities, KYC Providers) to securely format, hash, and digitally sign Zero-Knowledge (ZK) identity credentials.

## Overview
The Maat Issuer SDK operates under a "Zero-Cost, Zero-Liability" model:
* **Zero Blockchain Liability:** Institutions never write PII to a public ledger, maintaining perfect compliance with GDPR and eIDAS 2.0.
* **Zero Transaction Costs:** The institution signs the mathematical payload. The *citizen* pays the transaction fee to anchor their own Merkle Root on the Maat Blockchain.
* **Seamless Integration:** It connects seamlessly with any existing database architecture.

## Installation

```bash
npm install maat-issuer-sdk
```
*(Note: Since this is currently a local package, you can just require it directly from this directory).*

## Usage

### 1. Generate Issuer Keys (Run Once)
The institution must generate a permanent Public/Private key pair. The Public Key should be published on their official website (e.g., `gov.uk/digital-keys`). The Private Key must be stored securely.

```javascript
const { MaatIssuerSDK } = require('maat-issuer-sdk');

const keys = MaatIssuerSDK.generateKeyPair();
console.log("Private Key:", keys.privateKey);
console.log("Public Key:", keys.publicKey);
```

### 2. Issue a Verifiable Credential
When a citizen requests a digital ID, query your internal database, initialize the SDK with your Private Key, and issue the credential.

```javascript
const { MaatIssuerSDK } = require('maat-issuer-sdk');

// Initialize with your highly-secured Private Key
const sdk = new MaatIssuerSDK("YOUR_PRIVATE_KEY_HEX");

// Data fetched from your internal SQL/NoSQL database
const citizenData = {
    Name: "Arnold Santos",
    Age: "35",
    Clearance: "Level 5",
    IssueDate: "2026-04-05"
};

// Generate the ZK Proofs and sign the Merkle Root
const credential = sdk.issueCredential("Department of Defense", "Security Clearance", citizenData);

console.log(credential);
```

The output will be a JSON package containing the Merkle Root, the individual Selective Disclosure Proofs, and your Digital Signature. You can present this to the citizen as a QR Code or JSON download.

### 3. Verification (For Bouncers, Auditors, Third-Parties)
When a third party receives a specific claim from the citizen, they can verify that **you** (the Institution) actually signed it, using your public key.

```javascript
const { MaatIssuerSDK } = require('maat-issuer-sdk');

const isAuthentic = MaatIssuerSDK.verifyIssuerSignature(
    "ISSUER_PUBLIC_KEY_HEX",
    credential.issuerSignature,
    credential.merkleRoot
);

console.log("Authentic?", isAuthentic); // true
```

## How It Preserves Zero-Knowledge
Crucially, the Issuer SDK does **not** sign the raw JSON data. It computes the Merkle Tree locally and signs the **Merkle Root**. 
This allows third-party verifiers to check the Issuer's signature against the Root, while the citizen only has to reveal a single line of data (e.g., `Age: 35`) and its mathematical path to the Root.
