from dataclasses import dataclass
@dataclass
class Voter:
    voter_id: str
    name: str
    has_requested_signature: bool = False
    has_cast_vote: bool = False
