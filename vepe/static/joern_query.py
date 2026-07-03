from __future__ import annotations

import abc
from typing_extensions import Self

from vepe.base import Dictable
from vepe.workflow.workflow import LLMProcessor, Checker


class CodeQueryError(Exception):
    pass


class CodeRequest(Dictable, abc.ABC):

    @abc.abstractmethod
    def get_query(self) -> str:
        pass


class CodeResponse(Dictable, abc.ABC):

    @classmethod
    @abc.abstractmethod
    def parse_response(cls, joern_output: dict | list) -> Self:
        pass


class CodeQuery:
    FUNCTION = None  # overridden in subclasses
    INPUT_FORMAT = None  # overridden in subclasses
    OUTPUT_FORMAT = None  # overridden in subclasses
    Request: type[CodeRequest]
    Response: type[CodeResponse]

    @classmethod
    def doc(cls):
        return (f'### {cls.__name__}\n'
                f'#### Description\n'
                f'{cls.FUNCTION}\n'
                f'\n'
                f'#### Query Parameters\n'
                f'{cls.INPUT_FORMAT}\n'
                f'\n'
                f'#### Response Format\n'
                f'{cls.OUTPUT_FORMAT}\n'
                f'\n')


class CodeQueryState(abc.ABC):
    @abc.abstractmethod
    def get_code_query_errors(self) -> list[CodeQueryError]:
        pass


class NoCodeQueryErrorChecker(Checker):
    def param_dict(self) -> dict:
        return dict()

    def check(self, state: CodeQueryState) -> bool:
        errors = state.get_code_query_errors()
        return len(errors) == 0


class HasCodeQueryErrorChecker(Checker):
    def param_dict(self) -> dict:
        return dict()

    def check(self, state: CodeQueryState) -> bool:
        errors = state.get_code_query_errors()
        return len(errors) > 0


class FindFunctionInFile(CodeQuery):
    FUNCTION = ''
    INPUT_FORMAT = '''{
    "file_path": <string>,
    "function_name": <string>
}'''
    OUTPUT_FORMAT = ''''''

    class Request(CodeRequest):

        def __init__(self, file_path: str, function_name: str):
            self.file_path = file_path
            self.function_name = function_name

        @classmethod
        def from_dict(cls, data: dict) -> FindFunctionInFile.Request:
            return cls(
                file_path=data['file_path'],
                function_name=data['function_name'],
            )

        def to_dict(self) -> dict:
            return {
                'file_path': self.file_path,
                'function_name': self.function_name,
            }

        def get_query(self) -> str:
            return f"""
                    cpg.method
                    .filter(m => m.code != "<empty>" 
                            && m.code != "<global>" 
                            && m.filename == "{self.file_path}"
                            && m.name == "{self.function_name}")
                    .map(m => (m.id, m.code, m.lineNumber, m.lineNumberEnd, m.fullName, m.filename))
                    .l.toJson
                    """

    class Response(CodeResponse):
        @classmethod
        def parse_response(cls, joern_output: dict | list) -> FindFunctionInFile.Response:
            print(joern_output)
            return FindFunctionInFile.Response()


code_req2resp: dict[type[CodeRequest], type[CodeResponse]] = {
    query.Request: query.Response
    for query in CodeQuery.__subclasses__()
}

all_query_doc = '\n\n'.join(qc.doc() for qc in CodeQuery.__subclasses__())
