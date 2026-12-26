
import json
import sys
import asyncio
from agent.core import respond


async def main():
    if len(sys.argv) != 3:
        print("Usage: python run_tasks.py <tasks> <results>")
        sys.exit(1)

    tasks_file = sys.argv[1]
    results_file = sys.argv[2]

    with open(tasks_file, "r", encoding="utf-8") as file:
        tasks = json.load(file)

    results = []

    for task in tasks:
        session_id = task["id"]
        replies = []

        print(f"Running task: {session_id}")

        for message in task["messages"]:
            reply = await respond(
                session_id,
                message["user"],
                message["text"]
            )
            replies.append(reply)

        results.append({
            "id": session_id,
            "replies": replies
        })

    with open(results_file, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=2, ensure_ascii=False)

    print(f"Results saved to: {results_file}")


if __name__ == "__main__":
    asyncio.run(main())
