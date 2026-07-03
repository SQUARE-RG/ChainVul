from __future__ import annotations
from dataclasses import dataclass
import json
import os
from tqdm import tqdm

from step1 import VEN
from step2 import CodeZone
from vepe.base import Dictable, data_dir
from vepe.processor.base import VulnerabilityInfo


class Sample(Dictable):

    # metadata: VulnerabilityInfo
    # rcc: tuple[list[VEN], list[CodeZone], dict]  # ven list, codezone list, scope
    # context: tuple[dict[str, list[CodeZone]], dict]  # context, extra(line_ranges, consistency, consistency_implication)
    
    def __init__(self,
                 metadata: VulnerabilityInfo,
                 rcc: tuple[list[VEN], list[CodeZone], dict],
                 context: tuple[dict[str, list[CodeZone]], dict]):
        self.metadata = metadata
        self.rcc = rcc
        self.context = context
    
    @classmethod
    def from_dict(cls, data: dict) -> Sample:
        metadata = VulnerabilityInfo.from_dict(data['metadata'])
        rcc = (
            [VEN.from_dict(ven) for ven in data['rcc']['rcc_list']],
            [CodeZone.from_dict(cz) for cz in data['rcc']['codezone_list']],
            data['rcc']['scope']
        )
        context = (
            {group: [CodeZone.from_dict(cz) for cz in ctx] for group, ctx in data['context']['context'].items()},
            data['context']['extra']
        )
        return cls(metadata=metadata, rcc=rcc, context=context)
    
    def to_dict(self) -> dict:
        return {
            'metadata': self.metadata.to_dict(),
            'rcc': {
                'rcc_list': [ven.to_dict() for ven in self.rcc[0]],
                'codezone_list': [cz.to_dict() for cz in self.rcc[1]],
                'scope': self.rcc[2]
            },
            'context': {
                'context': {group: [cz.to_dict() for cz in ctx] for group, ctx in self.context[0].items()},
                'extra': self.context[1]
            }
        }
    
    
    @classmethod
    def _load_item(cls, path: str) -> dict:
        with open(path, 'r') as f:
            return json.load(f)
    
    @classmethod
    def _save_item(cls, path: str, item: dict) -> None:
        with open(path, 'w') as f:
            json.dump(item, f)
    
    @classmethod
    def _load_list(cls, path: str, item_cls: type[Dictable]) -> list[Dictable]:
        with open(path, 'r') as f:
            return [item_cls.from_dict(item_d) for item_d in json.load(f)]
    
    @classmethod
    def _save_list(cls, path: str, items: list) -> None:
        with open(path, 'w') as f:
            json.dump([item.to_dict() for item in items], f)
    
    @classmethod
    def pack(cls, cve_id: str) -> Sample:
        # multiple files -> return Sample
        def get_path(folders: list[str], suffix: str = '_0') -> str:
            return os.path.join(data_dir, *folders, f'{cve_id}{suffix}.json')
        vi = VulnerabilityInfo.load_data(cve_id)
        rcc = (
            cls._load_list(get_path(['step1_results']), VEN), 
            cls._load_list(get_path(['step2_results']), CodeZone),
            cls._load_item(get_path(['scopes']))
        )
        del rcc[2]['usage']
        context = ({
            group: cls._load_list(get_path(['context', group]), CodeZone) 
            for group in ['patch_vuln', 'patch_fixed', 'fi_vuln', 'fi_fixed']
        })
        extra = {
            'line_ranges_vuln': cls._load_item(get_path(['context', 'line_ranges'], suffix='_0_vuln')),
            'line_ranges_fixed': cls._load_item(get_path(['context', 'line_ranges'], suffix='_0_fixed')),
            'consistency': cls._load_item(get_path(['context', 'consistency'])),
            'consistency_implication': cls._load_item(get_path(['context', 'consistency'], suffix='_0_implication'))
        }
        return Sample(metadata=vi, rcc=rcc, context=(context, extra))
    
    def unpack(self) -> None:
        # Sample -> multiple files
        cve_id = self.metadata.cve.cve_id
        def get_path(folders: list[str], suffix: str = '') -> str:
            path = os.path.join(data_dir, *folders, f'{cve_id}{suffix}.json')
            os.makedirs(os.path.dirname(path), exist_ok=True)
            return path
        context, extra = self.context
        self._save_item(get_path(['context', 'line_ranges'], suffix='_0_vuln'), extra['line_ranges_vuln'])
        self._save_item(get_path(['context', 'line_ranges'], suffix='_0_fixed'), extra['line_ranges_fixed'])
        self._save_item(get_path(['context', 'consistency']), extra['consistency'])
        self._save_item(get_path(['context', 'consistency'], suffix='_0_implication'), extra['consistency_implication'])
        for group, ctx in context.items():
            ctx: list[CodeZone]
            self._save_list(get_path(['context', group]), ctx)
        ven_list, cz_list, scope = self.rcc
        self._save_list(get_path(['step1_results']), ven_list)
        self._save_list(get_path(['step2_results']), cz_list)
        self._save_item(get_path(['scopes']), scope)
    
    
class Dataset:
    def __init__(self, samples: list[Sample]):
        self.samples = samples
    
    @property
    def cve_id_list(self) -> list[str]:
        return [sample.metadata.cve.cve_id for sample in self.samples]
    
    @classmethod
    def pack(cls, cve_id_list: list[str]) -> Dataset:
        samples = []
        for cve_id in tqdm(cve_id_list, desc="Packing samples"):
            samples.append(Sample.pack(cve_id))
        return Dataset(samples)
    
    def unpack(self, name: str) -> None:
        cve_id_list = []
        for sample in tqdm(self.samples, desc="Unpacking samples"):
            cve_id_list.append(sample.metadata.cve.cve_id)
            sample.unpack()
        with open(os.path.join(data_dir, 'cve_list', f'{name}.json'), 'w') as f:
            json.dump(cve_id_list, f)
        
    @classmethod
    def from_json(cls, path: str) -> Dataset:
        with open(path, 'r') as f:
            data = json.load(f)
        samples = [Sample.from_dict(sample_data) for sample_data in data]
        return cls(samples)
    
    def to_json(self, path: str, **kwargs) -> None:
        with open(path, 'w') as f:
            json.dump([sample.to_dict() for sample in self.samples], f, **kwargs)
