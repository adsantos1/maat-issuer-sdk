const EC = require('elliptic').ec;
const CryptoJS = require('crypto-js');
const os = require('os');

const ec = new EC('secp256k1');

class MerkleTree {
    constructor(leaves) {
        this.leaves = leaves.map(leaf => CryptoJS.SHA256(leaf).toString(CryptoJS.enc.Hex));
        this.tree = [this.leaves];
        this._buildTree();
    }

    _buildTree() {
        let currentLayer = this.leaves;
        while (currentLayer.length > 1) {
            let nextLayer = [];
            for (let i = 0; i < currentLayer.length; i += 2) {
                let left = currentLayer[i];
                let right = (i + 1 < currentLayer.length) ? currentLayer[i + 1] : left;
                
                // NO SORTING: ensures index matters
                let combined = left + right;
                nextLayer.push(CryptoJS.SHA256(combined).toString(CryptoJS.enc.Hex));
            }
            this.tree.push(nextLayer);
            currentLayer = nextLayer;
        }
    }

    getRoot() {
        return this.tree.length > 0 ? this.tree[this.tree.length - 1][0] : null;
    }

    getProof(index) {
        if (index < 0 || index >= this.leaves.length) return null;
        let proof = [];
        let currentIndex = index;
        for (let i = 0; i < this.tree.length - 1; i++) {
            let layer = this.tree[i];
            if (currentIndex % 2 === 0) {
                let sibling = (currentIndex + 1 < layer.length) ? layer[currentIndex + 1] : layer[currentIndex];
                proof.push(sibling);
            } else {
                proof.push(layer[currentIndex - 1]);
            }
            currentIndex = Math.floor(currentIndex / 2);
        }
        return proof;
    }
}

class MaatIssuerSDK {
    constructor(privateKeyHex) {
        if (!privateKeyHex) throw new Error("Private key is required to initialize MaatIssuerSDK.");
        this.keyPair = ec.keyFromPrivate(privateKeyHex);
        this.publicKey = this.keyPair.getPublic('hex');
    }

    /**
     * Generates a unique, deterministic hardware fingerprint for the server running this SDK.
     * This acts as a 'Hardware Anchor' for premium provenance.
     */
    static getHardwareFingerprint() {
        try {
            const interfaces = os.networkInterfaces();
            let macAddress = "unknown_mac";
            for (const name of Object.keys(interfaces)) {
                for (const iface of interfaces[name]) {
                    if (!iface.internal && iface.mac !== '00:00:00:00:00:00') {
                        macAddress = iface.mac;
                        break;
                    }
                }
                if (macAddress !== "unknown_mac") break;
            }

            const sysPlatform = os.platform();
            const sysRelease = os.release();
            const machineArch = os.arch();
            const nodeName = os.hostname();

            const rawFingerprint = `${macAddress}-${sysPlatform}-${sysRelease}-${machineArch}-${nodeName}`;
            return CryptoJS.SHA256(rawFingerprint).toString(CryptoJS.enc.Hex);
        } catch (error) {
            return CryptoJS.SHA256(Date.now().toString()).toString(CryptoJS.enc.Hex);
        }
    }

    /**
     * Generates a new secp256k1 key pair for an Issuer.
     */
    static generateKeyPair() {
        const key = ec.genKeyPair();
        return {
            privateKey: key.getPrivate('hex'),
            publicKey: key.getPublic('hex')
        };
    }

    /**
     * Formats an object into a flat array of string claims (e.g., "age:35").
     * Uses strict formatting to ensure hash consistency.
     */
    static formatClaims(dataObject) {
        return Object.entries(dataObject).map(([key, value]) => {
            // Trim whitespace and ensure strict Key:Value format
            return `${String(key).trim()}: ${String(value).trim()}`;
        });
    }

    /**
     * Issues a Verifiable Credential.
     * Generates a Merkle Tree from the claims, signs the Merkle Root, and returns the full package.
     */
    issueCredential(issuerName, documentType, subjectData) {
        // 1. Format the data into string claims
        const claims = MaatIssuerSDK.formatClaims(subjectData);

        // 2. Generate the Merkle Tree
        const tree = new MerkleTree(claims);
        const root = tree.getRoot();

        // 3. Sign the Merkle Root
        // IMPORTANT: The issuer signs the ROOT, not the raw JSON. 
        // This preserves Zero-Knowledge Selective Disclosure for the user!
        const signature = this.keyPair.sign(root).toDER('hex');

        // 4. Generate Proofs for all claims
        const selectiveDisclosureProofs = claims.map((claim, index) => ({
            field: claim,
            index: index,
            proof: tree.getProof(index)
        }));

        // 5. Generate Hardware Fingerprint for Server Provenance
        const hardwareFingerprint = MaatIssuerSDK.getHardwareFingerprint();

        // 6. Return the standard Verifiable Credential Package
        return {
            issuer: {
                name: issuerName,
                publicKey: this.publicKey,
                hardware_fingerprint: hardwareFingerprint
            },
            documentType: documentType,
            merkleRoot: root,
            issuerSignature: signature,
            timestamp: new Date().toISOString(),
            selectiveDisclosureProofs: selectiveDisclosureProofs
        };
    }

    /**
     * Utility for a third-party (e.g., Bouncer) to verify the Issuer's signature on a given Merkle Root.
     */
    static verifyIssuerSignature(publicKeyHex, signatureHex, merkleRoot) {
        try {
            const key = ec.keyFromPublic(publicKeyHex, 'hex');
            return key.verify(merkleRoot, signatureHex);
        } catch (e) {
            return false;
        }
    }
}

module.exports = { MaatIssuerSDK, MerkleTree };