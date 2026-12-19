
def evaluate_detection(actual_attack_ips, predicted_attack_ips):

    actual = set(actual_attack_ips)
    predicted = set(predicted_attack_ips)

    true_positives = len(actual & predicted)
    false_positives = len(predicted - actual)
    false_negatives = len(actual - predicted)

    precision = (
        true_positives / (true_positives + false_positives)
        if true_positives + false_positives else 0
    )

    recall = (
        true_positives / (true_positives + false_negatives)
        if true_positives + false_negatives else 0
    )

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score
    }
