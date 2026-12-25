import math
from collections import Counter

def calculate_shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not data:
        return 0.0
    
    entropy = 0.0
    length = len(data)
    counts = Counter(data)
    
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
        
    return round(entropy, 3)

def is_high_entropy(data: str, threshold: float = 3.8) -> bool:
    """Evaluate whether candidate string exceeds entropy threshold."""
    # Discard very short tokens to minimize false positives
    if len(data) < 16:
        return False
    return calculate_shannon_entropy(data) >= threshold