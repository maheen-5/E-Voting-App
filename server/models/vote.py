from dataclasses import dataclass
@dataclass
class VoteRecord:
    candidate: str
    message: str
    signature: int
    message_hash: int
