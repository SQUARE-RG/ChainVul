import os
import re
import tempfile
import time

from loguru import logger


def check_screen(name: str) -> bool:
    ls = os.popen('screen -ls').read()
    existing = re.compile(r'\d+\.' + name).findall(ls)
    return len(existing) > 0


def screen_kill(name: str):
    ls = os.popen('screen -ls').read()
    existing = re.compile(r'\d+\.' + name).findall(ls)
    for ss in existing:
        os.system(f'screen -S {ss} -X quit')
        logger.info(f'({name}) Killed screen {ss}')


def screen_run(name: str, commands: list[str], kill_existing: bool = True, try_count: int = 3) -> bool:
    if kill_existing:
        screen_kill(name)

    for tried in range(try_count):
        os.system(f'screen -dmS {name}')
        logger.info(f'({name}) Started {name}')
        tmp_path = tempfile.mktemp()
        merged_commands = [' && '.join(commands) + f' && echo ok > {tmp_path} || echo failed > {tmp_path}']
        for cmd in merged_commands:
            os.system(f'screen -x -S {name} -p 0 -X stuff "{cmd}\n"')
            logger.info(f'({name}) Executed: {cmd}')
        while not os.path.isfile(tmp_path):
            time.sleep(0.1)
        with open(tmp_path, 'r') as f:
            content = f.read().strip()
        ok = content == 'ok'
        screen_kill(name)
        if ok:
            return True
    raise RuntimeError(f'Screen task {name} failed after {try_count} tries')
