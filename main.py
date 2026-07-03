import argparse

from common import n_threads
from detect import Detect, PostDetect
from get_context import GetContext
from get_scope import GetScope
from step1 import Step1
from step2 import Step2
from vepe.base import data_dir
from vepe.process import run_processes
from match import Match
from common import cve_list


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['construct', 'evaluate'], help='Mode to run the program in')
    args = parser.parse_args()
    if args.mode == 'construct':
        process_classes = [Step1, Step2, GetContext, GetScope]
    elif args.mode == 'evaluate':
        process_classes = [Detect, PostDetect, Match]
    else:
        raise ValueError(f"Unknown mode: {args.mode}")
    run_processes(
        process_classes=process_classes,
        cve_list=cve_list,
        n_threads=n_threads,
    )
