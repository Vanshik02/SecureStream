
import hashlib

from blockchain.blockchain_service import (
    register_video,
    verify_video
)

# Generate a sample SHA-256 hash
sample_data = "SecureStream Blockchain Test"

video_hash = hashlib.sha256(
    sample_data.encode()
).hexdigest()

recording_id = "SS_TEST_001"

print("Video Hash:", video_hash)

# Register hash on blockchain
result = register_video(recording_id, video_hash)

print("\nRegistration Successful!")
print("Transaction:", result["transaction_hash"])
print("Block:", result["block_number"])

# Verify hash
verified = verify_video(recording_id, video_hash)

print("\nVerification Result:", verified)

# Test modified hash
modified_hash = hashlib.sha256(
    b"Modified SecureStream Video"
).hexdigest()

modified_result = verify_video(
    recording_id,
    modified_hash
)

print("Modified Video Verification:", modified_result)
