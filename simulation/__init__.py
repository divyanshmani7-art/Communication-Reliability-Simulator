"""CRS Simulation Package — Error Generators, Stochastic Channels, and Discrete-Event Engine."""

from simulation.binary_symmetric import BinarySymmetricChannel
from simulation.gilbert_elliott import GilbertElliottChannel

__all__ = [
    "BinarySymmetricChannel",
    "GilbertElliottChannel",
]
