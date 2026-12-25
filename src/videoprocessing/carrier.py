"""G1 carrier map: EBSP-safe CAVLC trailing-sign embedding.

This module deliberately contains no cryptography. G0 proved the AEAD wrapper
in isolation; the validation plan keeps crypto separate until G1 and G2 have
reported. Here the "payload" is simply a sequence of bits.

Carrier definition
------------------
A candidate site is a trailing +/-1 luma residual sign in a non-reference
B-slice, in decode order. It is *EBSP-safe* when its sign bit lies in the low
nibble of a byte whose high nibble is non-zero. Flipping such a bit leaves the
byte in 0x10..0xFF: it can never need an emulation-prevention byte and is
always non-zero, so it always resets the zero run. Every combination of
low-nibble sign flips in the byte preserves that property. Flipping therefore
changes exactly that one EBSP byte and cannot change NAL length or escape any
other byte. Eligibility depends only on the immutable high nibble and is
symmetric between cover and stego.

Sign convention: a positive trailing coefficient carries bit 0, a negative
one carries bit 1. The sender flips only when the current sign differs from
the payload bit. No token, magnitude, run, block order, or byte length is
rewritten.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from .cavlc import CavlcError, CavlcParser, NalUnit, Site


class CarrierError(ValueError):
    """Invalid carrier request or capacity violation."""


def site_ebsp_safe(nal: NalUnit, site: Site) -> bool:
    """Return True if this sign bit is in an EBSP-inert low-nibble position."""
    if site.nal_index != nal.index or site.rbsp_bit < 0:
        return False
    byte_index, in_byte = divmod(site.rbsp_bit, 8)
    if byte_index >= len(nal.payload_rbsp):
        return False
    if site.mask != (0x80 >> in_byte):
        return False
    byte = nal.payload_rbsp[byte_index]
    return site.mask <= 0x08 and (byte & 0xF0) != 0


def eligible_sites(parser: CavlcParser) -> list[Site]:
    """Return EBSP-safe trailing-sign sites in deterministic decode order."""
    by_index = {nal.index: nal for nal in parser.nals}
    return [
        site for site in parser.sites if site_ebsp_safe(by_index[site.nal_index], site)
    ]


def carrier_capacity(cover: bytes) -> int:
    """Count EBSP-safe carrier bits in an Annex B CAVLC stream."""
    return len(eligible_sites(CavlcParser.parse(cover)))


@dataclass(frozen=True)
class EmbeddedSite:
    """One carrier decision in the embedding log."""

    site: Site
    cover_sign: int
    payload_bit: int
    flipped: bool


@dataclass(frozen=True)
class Embedding:
    """Result of a G1 embedding pass."""

    stego: bytes
    bits: tuple[int, ...]
    sites: tuple[EmbeddedSite, ...]
    eligible_count: int


def _bit_at(nal: NalUnit, site: Site) -> int:
    return 1 if nal.payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0


def embed_bits(cover: bytes, bits: Iterable[int]) -> Embedding:
    """Set the first ``len(bits)`` eligible carrier signs to ``bits``.

    The cover is never returned mutated in place. All bits are validated
    before any stream is emitted. Trailing sites beyond ``len(bits)`` keep
    their cover signs.
    """
    payload = tuple(int(bit) for bit in bits)
    if any(bit not in (0, 1) for bit in payload):
        raise CarrierError("payload bits must all be 0 or 1")
    parser = CavlcParser.parse(cover)
    candidates = eligible_sites(parser)
    if len(payload) > len(candidates):
        raise CarrierError(
            f"payload needs {len(payload)} sites; stream has {len(candidates)}"
        )
    by_index = {nal.index: nal for nal in parser.nals}
    flips_by_nal: dict[int, list[int]] = {}
    decisions: list[EmbeddedSite] = []
    for site, desired in zip(candidates, payload):
        current = _bit_at(by_index[site.nal_index], site)
        flipped = current != desired
        decisions.append(EmbeddedSite(site, current, desired, flipped))
        if flipped:
            flips_by_nal.setdefault(site.nal_index, []).append(site.rbsp_bit)

    # Rebuild only changed NAL payloads; preserve every framing byte and all
    # trailing_zero_8bits outside the EBSP exactly.
    out = bytearray()
    cursor = 0
    for nal in parser.nals:
        if nal.index not in flips_by_nal:
            continue
        new_ebsp = nal.with_flipped_rbsp_bits(flips_by_nal[nal.index])
        if len(new_ebsp) != len(nal.payload_ebsp):
            raise CarrierError(
                f"NAL {nal.index} changed EBSP length "
                f"({len(nal.payload_ebsp)} -> {len(new_ebsp)})"
            )
        out += cover[cursor : nal.header_offset + 1]
        out += new_ebsp
        cursor = nal.end_offset
    out += cover[cursor:]
    stego = bytes(out)
    if len(stego) != len(cover):
        raise CarrierError("embedded stream changed total byte length")
    return Embedding(stego, payload, tuple(decisions), len(candidates))


def recover_bits(stego: bytes, count: int) -> list[int]:
    """Read the first ``count`` carrier bits from a stream's sign bytes."""
    if count < 0:
        raise CarrierError("bit count must be non-negative")
    parser = CavlcParser.parse(stego)
    candidates = eligible_sites(parser)
    if count > len(candidates):
        raise CarrierError(
            f"requested {count} bits; stream exposes {len(candidates)} carriers"
        )
    by_index = {nal.index: nal for nal in parser.nals}
    return [_bit_at(by_index[site.nal_index], site) for site in candidates[:count]]


def eligible_site_dicts(parser: CavlcParser) -> list[dict]:
    """JSON-friendly listing for evidence logs."""
    return [site.as_dict() for site in eligible_sites(parser)]
