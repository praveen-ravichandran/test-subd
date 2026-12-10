
import csv
import json
import time
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.resolver
import dns.exception
import dns.rdatatype

OUT = Path("results")
INPUT = OUT / "in-scope.txt"

WORKERS = 10
MAX_QPS = 15
TIMEOUT = 3
RETRIES = 1

lock = threading.Lock()
last_request = 0.0

resolver = dns.resolver.Resolver()
resolver.timeout = TIMEOUT
resolver.lifetime = TIMEOUT + 1
resolver.retry_servfail = False


def rate_limit():
    global last_request

    with lock:
        now = time.monotonic()
        delay = max(0, (1 / MAX_QPS) - (now - last_request))

        if delay:
            time.sleep(delay)

        last_request = time.monotonic()


def query(name, record_type):
    for attempt in range(RETRIES + 1):
        try:
            rate_limit()

            answer = resolver.resolve(
                name,
                record_type,
                lifetime=TIMEOUT
            )

            return {
                "status": "ANSWER",
                "values": [str(x).rstrip(".") for x in answer]
            }

        except dns.resolver.NXDOMAIN:
            return {"status": "NXDOMAIN", "values": []}

        except dns.resolver.NoAnswer:
            return {"status": "NOANSWER", "values": []}

        except dns.resolver.NoNameservers:
            return {"status": "SERVFAIL", "values": []}

        except (dns.exception.Timeout, OSError):
            if attempt == RETRIES:
                return {"status": "TIMEOUT", "values": []}

    return {"status": "UNKNOWN", "values": []}


def inspect(host):
    cname = query(host, "CNAME")
    a = query(host, "A")
    aaaa = query(host, "AAAA")

    targets = cname["values"]

    target_results = []

    for target in targets:
        target_a = query(target, "A")
        target_aaaa = query(target, "AAAA")

        missing = (
            target_a["status"] == "NXDOMAIN"
            and target_aaaa["status"] == "NXDOMAIN"
        )

        target_results.append({
            "target": target,
            "a_status": target_a["status"],
            "aaaa_status": target_aaaa["status"],
            "potential_dangling": missing
        })

    candidate = any(
        item["potential_dangling"]
        for item in target_results
    )

    return {
        "hostname": host,
        "cname": targets,
        "cname_status": cname["status"],
        "a_status": a["status"],
        "aaaa_status": aaaa["status"],
        "target_checks": target_results,
        "potential_dangling": candidate
    }


def main():
    hosts = sorted(set(
        line.strip()
        for line in INPUT.read_text().splitlines()
        if line.strip()
    ))

    print(f"[INFO] Hosts to inspect: {len(hosts)}")

    results = []

    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        futures = {
            executor.submit(inspect, host): host
            for host in hosts
        }

        completed = 0

        for future in as_completed(futures):
            host = futures[future]
            completed += 1

            try:
                result = future.result()
            except Exception as error:
                result = {
                    "hostname": host,
                    "error": str(error),
                    "potential_dangling": False
                }

            results.append(result)

            if completed % 250 == 0:
                print(f"[INFO] Processed {completed}/{len(hosts)}")

    results.sort(key=lambda item: item["hostname"])

    with (OUT / "dns-results.jsonl").open("w") as file:
        for item in results:
            file.write(json.dumps(item) + "\n")

    with (OUT / "dns-report.csv").open("w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "hostname",
                "cname",
                "cname_status",
                "a_status",
                "aaaa_status",
                "potential_dangling"
            ]
        )

        writer.writeheader()

        for item in results:
            writer.writerow({
                "hostname": item["hostname"],
                "cname": ";".join(item.get("cname", [])),
                "cname_status": item.get("cname_status", ""),
                "a_status": item.get("a_status", ""),
                "aaaa_status": item.get("aaaa_status", ""),
                "potential_dangling": item.get(
                    "potential_dangling", False
                )
            })

    print("[INFO] DNS audit finished")


if __name__ == "__main__":
    main()
