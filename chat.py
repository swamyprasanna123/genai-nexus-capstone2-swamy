import asyncio
from agent.core import respond


async def main():
    answer = await respond(
        "incident-test",
        "Swamy",
        "Investigate the payments service. Check firing alerts, metrics, logs and recent deployments. Identify the root cause and recommend the safest remediation. Do not execute any changes yet."
    )

    print("\nIncident Investigation:")
    print(answer)


if __name__ == "__main__":
    asyncio.run(main())