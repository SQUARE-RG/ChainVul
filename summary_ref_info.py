import os
import json
import re

from termcolor import colored
from common import SERVICE_MODELS
from step1 import _invoke_llm
from vepe.base import data_dir
from vepe.process import LLMCostRecorder
from vepe.processor.base import VulnerabilityInfo
from get_ref import Item, FailedItem
from vepe.utils.error import handle_error
from vepe.utils.threads import run_tasks_with_threads

def get_ref_info_str(cve_id: str):
    reference_text = ""
    with open(
        os.path.join(data_dir, "ref_info", f"{cve_id}.json"), "r", encoding="utf-8"
    ) as f:
        items_data = json.load(f)
    ref_items = [Item.auto_from_dict(item_data) for item_data in items_data]
    contain_error_item = any(isinstance(item, FailedItem) for item in ref_items)
    assert (
        not contain_error_item
    ), f'Failed item: {", ".join([item.error_message[:50] for item in ref_items if isinstance(item, FailedItem)])}'
    for item in ref_items:
        reference_text += (
            "-" * 50 + f"\nWebpage {item.link}:\n{item.info}\n" + "-" * 50 + "\n"
        )
    return reference_text

def summary_ref_info(cve_id: str):
    result_path = os.path.join(data_dir, "ref_info_summary", f"{cve_id}.txt")
    if os.path.exists(result_path):
        return
    error_path = os.path.join(data_dir, "errors", "summary_ref", f"{cve_id}.txt")
    if os.path.exists(error_path):
        return

    prompt = f"""You are a helpful assistant for summarizing vulnerability reference information.
Each CVE has a set of reference webpages that may contain useful information for understanding the vulnerability.
However, these webpages may be forbidden to access, or may contain a large amount of information that is not relevant to the vulnerability.
Your task is to read the reference information for a given CVE, and extract information that is relevant to the given CVE vulnerability.

You will be provided with:
1. The CVE description, which describes the vulnerability in natural language.
2. The reference information, which is a collection of content extracted from the reference webpages for the CVE. The reference information may relevant to the vulnerability, but may also contain irrelevant information.

Rules and constraints:
- You should extract ALL the useful information you can find in the reference information. Do NOT miss any useful information.
- The information should be complete and detailed, it is acceptable to not be concise. The most important thing is to be complete and not miss any useful information.
- You do NOT generate any content that is not directly supported by the reference information. You can only extract and summarize the information that is explicitly present in the reference information.
- You do NOT need to explain why the information is useful, just provide the useful information directly.
""".replace('{{', '{').replace('}}', '}').strip()
    recorder = LLMCostRecorder()
    before_summary = get_ref_info_str(cve_id)
    vi = VulnerabilityInfo.load_data(cve_id)
    messages = [
            {"role": "system", "content": prompt},
            {"role": "user", "content": f'Here is the CVE description: \n\n{vi.cve.description}'},
            {"role": "user", "content": f'Here is the reference information for {cve_id}:\n\n{before_summary}'},
        ]
    text, _ = _invoke_llm(SERVICE_MODELS['summary_ref'], messages, recorders=[recorder], name='summary_ref')
    
    os.makedirs(os.path.join(data_dir, "ref_info_summary"), exist_ok=True)
    with open(result_path, "w", encoding="utf-8") as f:
        f.write(f'{json.dumps(recorder.to_dict())}\n{text}\n')

def sr_worker(tid, cve_id):
    summary_ref_info(cve_id)


def sr_error_handler(tid: int, cve_id: str, e: Exception):
    handle_error(e, "summary_ref", cve_id)


def print_ready_status(cve_list):
    failed_cve_list = []
    error_patterns = [
        ("GitHub 401", r"^Failed item: 401 Client Error: Unauthorized for url: .+$"),
        ("GitHub Connection (use proxy at terminal)", r"^Failed item: HTTPSConnectionPool\(host='github.com', port=443\).+$"),
        ("Page visit", r"^Failed item: Page.goto.+$"),
    ]

    def classify_error_message(message: str) -> str:
        for name, pattern in error_patterns:
            if re.search(pattern, message, flags=re.IGNORECASE):
                return name
        print(f'Unclassified error message: {message}')
        return "other"

    print("Ready to summarize reference information for the following CVEs:")
    print("[D] - Summary is already finished")
    print("[✔] - Ref-info is ready to be summarized")
    print("[X] - Ref-info is not ready to be summarized")
    print("[-] - Ref-info not found")
    print()

    to_summary = []
    n_finished, n_error, n_ready = 0, 0, 0
    error_category_counter = {}

    for i, cve_id in enumerate(cve_list):
        if os.path.exists(os.path.join(data_dir, "ref_info", f"{cve_id}.json")):
            try:
                get_ref_info_str(cve_id)
            except Exception as e:
                status = colored(f"[X]", "red")
                failed_cve_list.append(cve_id)
                n_error += 1
                category = classify_error_message(str(e))
                error_category_counter[category] = error_category_counter.get(category, 0) + 1
            else:
                if os.path.exists(os.path.join(data_dir, "ref_info_summary", f"{cve_id}.txt")):
                    status = colored("[D]", "grey")
                    n_finished += 1
                else:
                    status = colored("[✔]", "green")
                    n_ready += 1
                    to_summary.append(cve_id)
        else:
            status = colored("[-]", "yellow")
            n_error += 1
        print(f"{i:3d}{status}{cve_id:20s}", end='')
        if i % 5 == 4:
            print()
    print(f"Total CVEs: {len(cve_list)}, To summarize: {len(to_summary)}=={n_ready}, Finished: {n_finished}, Errors: {n_error}")
    if error_category_counter:
        print("Error category stats (by exception message):")
        for category, count in sorted(error_category_counter.items(), key=lambda x: (-x[1], x[0])):
            print(f"  - {category}: {count}")
    print()
    print(f"Failed CVEs: {failed_cve_list}")
    return to_summary

def main():
    n_threads = 20
    from common import cve_list
    to_summary = print_ready_status(cve_list)
    input('Press Enter to start summarizing reference information for the above CVEs...')
    run_tasks_with_threads(
        to_summary, sr_worker, max_workers=n_threads, error_handler=sr_error_handler
    )

if __name__ == "__main__":
    main()
