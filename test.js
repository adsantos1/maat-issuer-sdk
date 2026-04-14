const { MaatIssuerSDK } = require('./index.js');

// 1. The University generates their official keys (Done once)
const universityKeys = MaatIssuerSDK.generateKeyPair();
console.log("University Public Key (Published on website):", universityKeys.publicKey);

// 2. Initialize the SDK with the University's Private Key
const sdk = new MaatIssuerSDK(universityKeys.privateKey);

// 3. The data the University wants to issue to the student
const studentData = {
    Name: "Arnold Santos",
    Degree: "BSc Computer Science",
    GraduationYear: "2026",
    Honors: "First Class"
};

// 4. Issue the Verifiable Credential
console.log("\n--- ISSUING CREDENTIAL ---");
const credential = sdk.issueCredential("Maat University", "Digital Diploma", studentData);
console.log(JSON.stringify(credential, null, 2));

// 5. Verification (The Employer's side)
console.log("\n--- VERIFYING ISSUER SIGNATURE ---");
// The Employer checks the root against the University's public key
const isAuthentic = MaatIssuerSDK.verifyIssuerSignature(
    universityKeys.publicKey,
    credential.issuerSignature,
    credential.merkleRoot
);

console.log("Is the signature from Maat University valid?", isAuthentic);
