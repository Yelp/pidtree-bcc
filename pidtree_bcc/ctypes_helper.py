"""
Some utilities instrumenting ctypes declaration to make them more
"object-oriented friendly", mostly to facilitate testing.
"""
from __future__ import annotations

import ctypes
from functools import reduce
from typing import cast


class ComparableCtStructure(ctypes.Structure):
    """ Just a wrapper for ctypes structs, but comparable and printable """

    def __eq__(self, other: object) -> bool:
        for field in self._fields_:
            if getattr(self, field[0]) != getattr(other, field[0]):
                return False
        return True

    def __hash__(self) -> int:
        return reduce(lambda a, b: a ^ b, (hash(getattr(self, field[0])) for field in self._fields_), 0)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __repr__(self) -> str:
        fields = (f'{field[0]}={getattr(self, field[0])}' for field in self._fields_)
        return '{}({})'.format(self.__class__.__name__, ', '.join(fields))


def create_comparable_array_type(
    size: int,
    element_type: type[ctypes.Structure],
) -> type[ctypes.Array[ctypes.Structure]]:
    """ Create instrumented ctypes array type to allow comparisons (and prints nicely)

    :param int size: size of the array
    :param ctypes._CData element_type: Ctype of the array elements
    :return: array Ctype
    """

    def repr_method(self: ComparableCtStructure) -> str:
        return '{}({})'.format(self.__class__.__name__, ', '.join(str(e) for e in self))  # type: ignore[attr-defined]

    def eq_method(self: ComparableCtStructure, other: object) -> bool:
        _other = cast(ComparableCtStructure, other)
        if len(self) != len(_other):
            return False
        for a, b in zip(self, _other):
            if a != b:
                return False
        return True

    def neq_method(self: ComparableCtStructure, other: object) -> bool:
        return not self.__eq__(other)

    array_type = size * element_type
    array_type.__repr__ = repr_method  # type: ignore
    array_type.__eq__ = eq_method  # type: ignore
    array_type.__neq__ = neq_method  # type: ignore
    return array_type
