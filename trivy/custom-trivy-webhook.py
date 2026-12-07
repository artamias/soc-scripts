
#!/var/ossec/framework/python/bin/python3

import sys
import json
import requests
import logging

logging.basicConfig(
    filename="/var/ossec/logs/custom-trivy-webhook.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


def main():

    try:
        # Debug actual arguments
        logging.info("Received arguments: %s", sys.argv)

        # Alert JSON
        alert_file = sys.argv[1]

        with open(alert_file, "r") as f:
            alert = json.load(f)

        # Find webhook URL regardless of argument position
        webhook_url = next(
            (
                arg for arg in sys.argv[2:]
                if arg.startswith(("http://", "https://"))
            ),
            None
        )

        if not webhook_url:
            raise ValueError("Webhook URL not found in arguments")

        rule = alert.get("rule", {})
        agent = alert.get("agent", {})
        data = alert.get("data", {})

        payload = {
            "rule": {
                "level": rule.get("level"),
                "description": rule.get("description"),
            },
            "agent": {
                "ip": agent.get("ip"),
                "name": agent.get("name"),
                "id": agent.get("id"),
            },
            "data": {
                "project": data.get("project"),
                "target": data.get("target"),
                "vulnerability_id": data.get("vulnerability_id"),
                "package": data.get("package"),
                "version": data.get("version"),
                "fixed_version": data.get("fixed_version"),
                "severity": data.get("severity"),
                "title": data.get("title"),
            },
        }

        logging.info("Sending webhook to: %s", webhook_url)

        response = requests.post(
            webhook_url,
            json=payload,
            timeout=10
        )

        response.raise_for_status()

        logging.info(
            "Webhook sent successfully. HTTP status: %s",
            response.status_code
        )

    except Exception:
        logging.exception("Integration execution failed")
        sys.exit(1)


if __name__ == "__main__":
    main()