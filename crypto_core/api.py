from .blind_signature import BlindSignatureCrypto, ProtocolFlow, ThreatModel
from typing import Tuple, Dict, Any
import json

class BlindSignatureAPI:
    def __init__(self, key_size: int = 2048):
        self.crypto = BlindSignatureCrypto(key_size=key_size)  # API initializes the crypto core and generates keys
        self._initialized = False # When keys not generated 
    
    # Initialize system by generating RSA key pair
    def initialize(self) -> Dict[str, Any]:
        result = self.crypto.generate_key_pair()
        self._initialized = True
        return {
            'status': 'initialized',
            'public_key': {
                'exponent': result['public_key'][0],
                'modulus': result['public_key'][1]
            },
            'key_size': result['key_size']
        }
    
    # Public key for sharing with voters
    def get_public_key(self) -> Dict[str, int]:
        if not self._initialized:
            raise RuntimeError("System not initialized!!!")
        
        e, n = self.crypto.get_public_key()
        return {
            'exponent': e,
            'modulus': str(n)   
        }
    
    # Blind message for signing
    def blind(self, message: str) -> Dict[str, Any]:
        if not self._initialized:
            raise RuntimeError("System not initialized!!!")
        
        message_int = self.crypto.hash_message(message)  # Message converted to int
        public_key = self.crypto.get_public_key()  # Get public key
        # Blind the message using crypto core
        blinded_message, blinding_factor = self.crypto.blind_message(
            message_int, public_key
        )
        
        return {
            'blinded_message': blinded_message,
            'blinding_factor': blinding_factor,
            'message_hash': message_int
        }
    
    # Sign blinded message
    def sign(self, blinded_message: int) -> int:
        if not self._initialized:
            raise RuntimeError("System not initialized!!!")
        
        private_key = self.crypto.get_private_key()
        return self.crypto.sign_blinded_message(blinded_message, private_key)
    
    # Unblind signature to get final signature
    def unblind(self, blind_signature: int, blinding_factor: int) -> int:
        if not self._initialized:
            raise RuntimeError("System not initialized. Call initialize() first.")
        
        public_key = self.crypto.get_public_key()
        return self.crypto.unblind_signature(
            blind_signature, blinding_factor, public_key
        )
    
    # Verify blind signature against original message
    def verify(self, message: str, signature: int) -> bool:
        if not self._initialized:
            raise RuntimeError("System not initialized!!!")
        
        message_int = self.crypto.hash_message(message)
        public_key = self.crypto.get_public_key()
        
        return self.crypto.verify_signature(message_int, signature, public_key)
    
    # Get protocol flow information for documentation
    def get_protocol_info(self) -> Dict[str, Any]:
        return ProtocolFlow.get_protocol_steps()
    
    # Get threat model information
    def get_threat_model(self) -> Dict[str, Any]:
        return {
            'adversary': ThreatModel.get_attacker_assumptions(),
            'vulnerabilities': ThreatModel.get_potential_vulnerabilities()
        }

# Demonstration for API usage
def demo():
    print("Blind Signature API Demo")
    print("=" * 50)
    
    # Create API instance
    api = BlindSignatureAPI()
    
    # Initialize (generate keys)
    init_result = api.initialize()
    print(f"Initialized: {init_result['status']}")
    print(f"Public key exponent: {init_result['public_key']['exponent']}")
    print(f"Public key modulus (first 50 chars): {str(init_result['public_key']['modulus'])[:50]}...")
    print()
    
    # Test blind/sign/unblind/verify cycle
    test_messages = ["Vote for Alice", "Vote for Bob", "Abstain"]
    
    for msg in test_messages:
        print(f"Processing: '{msg}'")
        
        # Blind
        blind_result = api.blind(msg)
        print(f"  Blinded: {blind_result['blinded_message']}")
        
        # Sign (authority)
        blind_sig = api.sign(blind_result['blinded_message'])
        print(f"  Blind signature: {blind_sig}")
        
        # Unblind (voter)
        final_sig = api.unblind(blind_sig, blind_result['blinding_factor'])
        print(f"  Final signature: {final_sig}")
        
        # Verify
        is_valid = api.verify(msg, final_sig)
        print(f"  Verified: {is_valid}")
        print()
    
    # Show protocol info
    print("Protocol Steps:")
    for step_id, step_info in api.get_protocol_info().items():
        print(f"  {step_id}: {step_info['name']} - {step_info['actor']}")
    
    print()
    print("Demo complete!")


if __name__ == "__main__":
    demo()