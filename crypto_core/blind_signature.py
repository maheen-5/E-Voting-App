from cryptography.hazmat.primitives.asymmetric import rsa  # for RSA key generation
from cryptography.hazmat.primitives import hashes  # for hashing messages
from cryptography.hazmat.backends import default_backend  # for cryptographic backend
import sympy as sp  # for number theory functions like gcd and mod_inverse
import random  
import hashlib  # for hashing messages to integers
import json  # for structured output and potential API responses
from typing import Tuple, Dict, Any  # for type annotations
from dataclasses import dataclass  # for structured data storage of keys and results

@dataclass  # Stores RSA key pair components
class RSAKeyPair:
    public_exponent: int   # e
    private_exponent: int  # d
    modulus: int    # n = p * q
    prime_p: int    # p    
    prime_q: int    # q

class BlindSignatureCrypto:
    # Initialize blind signature crypto system with specified RSA key size 
    def __init__(self, key_size: int = 2048):
        self.key_size = key_size  # Store key size for key generation
        self.key_pair = None  # Holds RSA key pair after generation
        self._key_generated = False  # Flag to track if keys are generated
    # Generate secure RSA key pair consisting of public key (e, n) used for encryption and private key (d, n) used for signing
    def generate_key_pair(self) -> Dict[str, Any]:
        # Generate RSA private key using cryptography library, uses secure random number generation and probable prime testing
        private_key = rsa.generate_private_key(
            public_exponent=65537,  # Standard public exponent (F4 = 2^16+1)
            key_size=self.key_size,
            backend=default_backend()
        )

        private_key_numbers = private_key.private_numbers() # Extract key components from the generated private key 
        public_key_numbers = private_key_numbers.public_numbers  # Extract the public key numbers from the private key
        self.key_pair = RSAKeyPair(   # Store key components in structured dataclass for easy access
            public_exponent=public_key_numbers.e,
            private_exponent=private_key_numbers.d,
            modulus=public_key_numbers.n,
            prime_p=private_key_numbers.p,
            prime_q=private_key_numbers.q
        )
        self._key_generated = True  # Mark keys as generated
        
        # Return key components in a structured format
        return {
            'success': True,
            'public_key': (self.key_pair.public_exponent, self.key_pair.modulus),
            'private_key': (self.key_pair.private_exponent, self.key_pair.modulus),
            'key_size': self.key_size,
            'message': 'RSA key pair generated successfully!!!'
        }
    # Retrieve public key components (e, n) for sharing with voters to allow them to blind messages 
    def get_public_key(self) -> Tuple[int, int]:
        if not self._key_generated:
            raise RuntimeError("Keys not generated!!!")
        return (self.key_pair.public_exponent, self.key_pair.modulus)  # Tuple of (e, n)
    
    # Retrieve private key components (d, n) for signing blinded messages (should only be used by authority and never exposed to voters)
    def get_private_key(self) -> Tuple[int, int]:
        if not self._key_generated:
            raise RuntimeError("Keys not generated!!!")
        return (self.key_pair.private_exponent, self.key_pair.modulus)  # Tuple of (d, n)
    
    # Generate random blinding factor r (used as OTP for signature)
    def generate_blinding_factor(self, modulus: int) -> int:
        # Generate a random number of appropriate size less than modulus and odd
        while True:
            r = random.randint(2, modulus - 1)  # Generate random number with sufficient bits
            # Check if (gcd(r, n) = 1) 
            if sp.gcd(r, modulus) == 1:
                return r
    
    # Blinding a message using Chaum's blind signature protocol (m transformed to m' that hides original message from signer)
    def blind_message(self, message: int, public_key: Tuple[int, int]) -> Tuple[int, int]:
        # Mathematical Operation: m' = m * r^e mod n
        e, n = public_key  
        r = self.generate_blinding_factor(n)  # Generate blinding factor
        r_pow_e = pow(r, e, n)  # Calculate r^e mod n using efficient modular exponentiation
        blinded_message = (message * r_pow_e) % n  # Blinded message created
        return (blinded_message, r)  
    
    # Signing blinded message using RSA signing operation
    def sign_blinded_message(self, blinded_message: int, private_key: Tuple[int, int]) -> int:
        d, n = private_key
        blind_signature = pow(blinded_message, d, n)  # Blind signature computed using private key (RSA signing operation)
        return blind_signature
    
    # Recover original signed message
    def unblind_signature(self, blind_signature: int, blinding_factor: int, public_key: Tuple[int, int]) -> int:
        e, n = public_key
        r_inverse = sp.mod_inverse(blinding_factor, n)  # Compute r^-1 mod n such that (r * r^-1) % n = 1
        unblinded_signature = (blind_signature * r_inverse) % n  # Removal of blinding factor
        return unblinded_signature
    
    # Signature verification without revealing signer identity or message content 
    def verify_signature(self, original_message: int, signature: int, public_key: Tuple[int, int]) -> bool:
        e, n = public_key
        verified_message = pow(signature, e, n)  # signature ^ e mod n should equal original message 
        return verified_message == original_message  # Comparison, true if valid
    
    # Hash string message to an integer for signing (using SHA-256 to ensure fixed size and cryptographic properties)
    def hash_message(self, message: str) -> int:
        # Create SHA-256 hash of the message
        hash_obj = hashlib.sha256(message.encode())
        hash_bytes = hash_obj.digest()
        # Convert hash bytes to integer (gives a number within RSA modulus range)
        message_int = int.from_bytes(hash_bytes, byteorder='big')  

        return message_int  # Message as integer (hash value)

# Threat Model for security assumpltions and potential threats
class ThreatModel:
    @staticmethod
    def get_attacker_assumptions() -> Dict[str, str]:   # Documents capabilities and resources of potential attacker to guide security evaluation
        return {
            'attacker_type': 'Computational/Bounded',
            'assumptions': [
                'Attacker cannot solve RSA problem in polynomial time',
                'Attacker does not have access to private key',
                'Attacker may intercept all communications',
                'Attacker may attempt linkability attacks',
                'Attacker may try replay attacks',
                'Attacker has polynomial-time computation resources'
            ],
            'attack_capabilities': [
                'Eavesdrop on communication channels',
                'Attempt to correlate blind messages with unblinded messages',
                'Try to link multiple signatures to same signer',
                'Attempt to extract private key from compromised authority',
                'Replay previously signed messages'
            ],
            'security_goals': [
                'Unforgeability: Only authority can create valid signatures',
                'Blindness: Authority cannot see original message content',
                'Unlinkability: Cannot link signed message to voter',
                'Non-repudiation: Voter cannot deny requesting signature'
            ]
        }
    
    @staticmethod
    def get_potential_vulnerabilities() -> Dict[str, Any]:  # Document potential vulnerabilities and attacks  
        return {
            'linkability_attack': {
                'description': 'Attacker tries to link blind message to unblinded message',
                'severity': 'High',
                'mitigation': 'Use fresh blinding factor for each message'
            },
            'replay_attack': {
                'description': 'Attacker reuses a previously signed message',
                'severity': 'Medium',
                'mitigation': 'Include timestamps/nonces in messages'
            },
            'chosen_message_attack': {
                'description': 'Attacker tricks authority into signing specific message',
                'severity': 'Low',
                'mitigation': 'Verify message format before signing'
            },
            'collusion_attack': {
                'description': 'Voter colludes with authority to create linkable signature',
                'severity': 'Medium',
                'mitigation': 'Use multiple signers, require consensus'
            }
        }

# Protocol Flow of Chaum's Blind Signature Scheme
class ProtocolFlow:
    @staticmethod
    def get_protocol_steps() -> Dict[str, Any]:
        return {
            'step_1_key_generation': {
                'name': 'Key Generation',
                'actor': 'System/Authority',
                'description': 'Generate RSA key pair (e, d, n) where n = p * q',
                'math': 'Select primes p, q; compute n = p*q; choose e, compute d = e^-1 mod φ(n)',
                'output': 'Public key (e, n), Private key (d, n)'
            },
            'step_2_blinding': {
                'name': 'Message Blinding',
                'actor': 'Voter/Client',
                'description': 'Voter blinds their message using random factor r',
                'math': "m' = m * r^e mod n (where m is vote, r is random blinding factor)",
                'input': 'Original vote m, public key (e, n)',
                'output': 'Blinded message m\', blinding factor r'
            },
            'step_3_signing': {
                'name': 'Blind Signing',
                'actor': 'Authority/Signer',
                'description': 'Authority signs blinded message without knowing content',
                'math': "s' = (m')^d mod n",
                'input': 'Blinded message m\', private key (d, n)',
                'output': 'Blind signature s\''
            },
            'step_4_unblinding': {
                'name': 'Signature Unblinding',
                'actor': 'Voter/Client',
                'description': 'Voter removes blinding factor to get final signature',
                'math': 's = s\' * r^-1 mod n (where r^-1 is modular inverse of r)',
                'input': 'Blind signature s\', blinding factor r, public key (e, n)',
                'output': 'Final signature s on original message'
            },
            'step_5_verification': {
                'name': 'Signature Verification',
                'actor': 'Anyone/Verifier',
                'description': 'Verify signature without knowing who signed or what message was',
                'math': 'Verify: s^e mod n = m',
                'input': 'Signature s, original message m, public key (e, n)',
                'output': 'Boolean (valid/invalid)'
            }
        }
    
    # Chaum's demonstration 
    @staticmethod
    def demonstrate_protocol(message: str, crypto: BlindSignatureCrypto) -> Dict[str, Any]:
        # Step 1: Get public key
        public_key = crypto.get_public_key()
        private_key = crypto.get_private_key()
        
        # Step 2: Hash the message
        message_int = crypto.hash_message(message)
        
        # Step 3: Blind the message
        blinded_message, blinding_factor = crypto.blind_message(message_int, public_key)
        
        # Step 4: Sign the blinded message (authority side)
        blind_signature = crypto.sign_blinded_message(blinded_message, private_key)
        
        # Step 5: Unblind the signature (voter side)
        final_signature = crypto.unblind_signature(blind_signature, blinding_factor, public_key)
        
        # Step 6: Verify the signature
        is_valid = crypto.verify_signature(message_int, final_signature, public_key)
        
        # Return all results for demonstration
        return {
            'original_message': message,
            'message_hash': message_int,
            'blinded_message': blinded_message,
            'blinding_factor': blinding_factor,
            'blind_signature': blind_signature,
            'final_signature': final_signature,
            'verification_result': is_valid,
            'public_key': public_key,
            'private_key': private_key
        }


def main():
    print("=" * 70)
    print("CHAUM'S BLIND SIGNATURE DEMONSTRATION")
    print("=" * 70)
    print()
    
    # Create crypto system instance
    crypto = BlindSignatureCrypto(key_size=2048)
    
    # Generate key pair
    print("Step 1: Generating RSA Key Pair...")
    key_result = crypto.generate_key_pair()
    print(f"  ->Key generation successful (2048-bit RSA)")
    print()
    
    # Display protocol flow
    print("Step 2: Protocol Flow Documentation")
    print("-" * 50)
    protocol = ProtocolFlow.get_protocol_steps()
    for step_id, step_info in protocol.items():
        print(f"\n  {step_info['name']}:")
        print(f"    Actor: {step_info['actor']}")
        print(f"    Math: {step_info['math']}")
    print()
    
    # Display threat model
    print("Step 3: Threat Model")
    print("-" * 50)
    threat = ThreatModel.get_attacker_assumptions()
    print(f"  Attacker Type: {threat['attacker_type']}")
    print(f"  Security Goals: {', '.join(threat['security_goals'])}")
    print()
    
    # Demonstrate with sample votes
    print("Step 4: Protocol Demonstration")
    print("-" * 50)
    
    sample_votes = ["Vote for Candidate A", "Vote for Candidate B", "Abstain"]
    
    for vote in sample_votes:
        print(f"\n  Signing: '{vote}'")
        result = ProtocolFlow.demonstrate_protocol(vote, crypto)
        print(f"    Blinded message: {result['blinded_message']}")
        print(f"    Blind signature: {result['blind_signature']}")
        print(f"    Final signature: {result['final_signature']}")
        print(f"    Verification: {'--VALID--' if result['verification_result'] else '--INVALID--'}")
    
    print()
    print("=" * 70)
    print("DEMONSTRATION COMPLETE")
    print("=" * 70)
    
    return crypto

if __name__ == "__main__":
    crypto = main()