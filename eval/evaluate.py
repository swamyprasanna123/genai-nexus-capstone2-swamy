
import json
import sys
from pathlib import Path


def check_keywords(replies, groups, search_text):
    passed = 0

    for group in groups:
        keywords = [word.lower() for word in group]

        if any(word in search_text.lower() for word in keywords):
            passed += 1

    return passed, len(groups)


def main():
    if len(sys.argv) != 2:
        print("Usage: python eval/evaluate.py <results.json>")
        sys.exit(1)

    results_path = Path(sys.argv[1])
    test_path = Path("eval/test_set.json")

    with open(test_path, encoding="utf-8") as file:
        tests = json.load(file)

    with open(results_path, encoding="utf-8") as file:
        results = json.load(file)

    test_lookup = {task["id"]: task for task in tests}

    total_passed = 0
    total_checks = 0

    for result in results:
        task_id = result["id"]
        replies = result.get("replies", [])
        task = test_lookup.get(task_id)

        if task is None:
            print(f"{task_id}: No matching test case")
            continue

        checks = task["checks"]["reply"]

        all_passed, all_total = check_keywords(
            replies, checks.get("all", []), " ".join(replies)
        )

        last_reply = replies[-1] if replies else ""

        last_passed, last_total = check_keywords(
            replies, checks.get("last", []), last_reply
        )

        passed = all_passed + last_passed
        total = all_total + last_total

        total_passed += passed
        total_checks += total

        print(
            f"{task_id}: {passed}/{total} reply checks passed"
        )

    percentage = (
        (total_passed / total_checks) * 100
        if total_checks else 0
    )

    print("\nEvaluation Summary")
    print(f"Passed: {total_passed}/{total_checks}")
    print(f"Reply score: {percentage:.2f}%")


if __name__ == "__main__":
    main()
