"""I2 experimental adaptive layer: blockwise syndrome-coded sign changes.

This module is separate from the frozen G1 carrier.  It reuses the same
eligibility map and changes only already eligible sign bits.  A packet bit is
represented by a block syndrome rather than by one particular sign, so the
encoder can choose the cheapest small set of sites that produces the required
syndrome.

The design and the decisions fixed before any measurements are recorded in
``docs/i2_adaptive_detection_protocol.md``.  This module implements design A
(20 blocks of 12 syndrome bits = 240 payload bits).  It is an experimental
layer; the original G1/G2/G3/G5/G7 evidence is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from typing import Iterable, Sequence

from .carrier import CarrierError, eligible_sites
from .cavlc import CavlcParser, CavlcError, Site


D_BITS = 12
BLOCK_COUNT = 20
PAYLOAD_BITS = D_BITS * BLOCK_COUNT
MAX_SITES_PER_BLOCK = 256
MIN_SITES_PER_BLOCK = D_BITS
PARITY_DOMAIN = b"SCSS-264/I2-adaptive/v1/block-parity"
SITE_ORDER_LABEL = b"SCSS-264/I2-adaptive/v1/site-order"
COST_MODE_LOCAL = "local-consistency"
COST_MODE_UNIFORM = "uniform-control"
COST_MODE_PENALIZED = "local-penalized"
COST_MODES = (COST_MODE_LOCAL, COST_MODE_UNIFORM, COST_MODE_PENALIZED)
SELECTOR_MODE_HMAC = "hmac-global"
SELECTOR_MODE_SLICE_STRATIFIED = "hmac-slice-stratified"
SELECTOR_MODES = (SELECTOR_MODE_HMAC, SELECTOR_MODE_SLICE_STRATIFIED)
# Design B was declared after design A and before any B results: same
# additive local term, plus a fixed 16-quarter penalty for every flip.
PENALIZED_BASE_QUARTERS = 16


class SyndromeError(CarrierError):
    """Invalid adaptive-embedding request or an inconsistent trace."""


@dataclass(frozen=True)
class BlockTrace:
    """One block's deterministic coding decision."""

    block_index: int
    sites_per_block: int
    candidate_indices: tuple[int, ...]
    target_syndrome: int
    cover_syndrome: int
    chosen_positions: tuple[int, ...]
    total_weight: int

    @property
    def flipped_candidate_indices(self) -> tuple[int, ...]:
        return tuple(self.candidate_indices[j] for j in self.chosen_positions)


@dataclass(frozen=True)
class AdaptiveEmbedding:
    """Result of an adaptive design; indices refer to the eligible-site list."""

    stego: bytes
    packet_bits: tuple[int, ...]
    cost_mode: str
    eligible_count: int
    sites_per_block: int
    selected_candidate_indices: tuple[int, ...]
    weights: tuple[int, ...]
    blocks: tuple[BlockTrace, ...]

    @property
    def flip_candidate_indices(self) -> tuple[int, ...]:
        return tuple(
            index
            for block in self.blocks
            for index in block.flipped_candidate_indices
        )


@dataclass(frozen=True)
class AdaptiveRecovery:
    """Syndrome bits read by a receiver using only the stego and schedule key."""

    packet_bits: tuple[int, ...]
    cost_mode: str
    eligible_count: int
    sites_per_block: int
    selected_candidate_indices: tuple[int, ...]
    block_syndromes: tuple[int, ...]


def bits_from_bytes(packet: bytes) -> tuple[int, ...]:
    return tuple((byte >> (7 - bit)) & 1 for byte in packet for bit in range(8))


def bytes_from_bits(bits: Sequence[int]) -> bytes:
    if len(bits) % 8:
        raise SyndromeError("bit count is not a multiple of eight")
    output = bytearray()
    for offset in range(0, len(bits), 8):
        value = 0
        for bit in bits[offset : offset + 8]:
            if bit not in (0, 1):
                raise SyndromeError("packet bits must all be 0 or 1")
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)


def sites_per_block_for(capacity: int) -> int:
    return min(MAX_SITES_PER_BLOCK, capacity // BLOCK_COUNT)


def select_candidate_indices(
    scheduling_key: bytes,
    interval_index: int,
    candidate_count: int,
    sites_per_block: int,
    *,
    selector_mode: str = SELECTOR_MODE_HMAC,
    slice_indices: Sequence[int] | None = None,
) -> tuple[int, ...]:
    """Select sites by global HMAC rank or an exploratory slice-stratified rank.

    The global mode is the frozen I2 selection rule.  The slice-stratified
    mode is used only by the pre-registered broad-pool follow-up ablation:
    it spreads the same number of sites over the parsed slices and ranks
    within each slice by the same HMAC.  Slice membership is observable by
    the receiver and is unchanged by embedding.
    """

    needed = BLOCK_COUNT * sites_per_block
    if sites_per_block < MIN_SITES_PER_BLOCK:
        raise SyndromeError(
            f"capacity {candidate_count} gives {sites_per_block} sites/block; "
            f"need at least {MIN_SITES_PER_BLOCK}"
        )
    if needed > candidate_count:
        raise SyndromeError("selected site count exceeds candidate capacity")
    if selector_mode not in SELECTOR_MODES:
        raise SyndromeError(f"unknown selector mode {selector_mode!r}")
    interval_bytes = interval_index.to_bytes(4, "big")

    def rank_key(candidate_index: int) -> tuple[bytes, int]:
        digest = hmac.new(
            scheduling_key,
            SITE_ORDER_LABEL + interval_bytes + candidate_index.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        return digest, candidate_index

    if selector_mode == SELECTOR_MODE_SLICE_STRATIFIED:
        if slice_indices is None or len(slice_indices) != candidate_count:
            raise SyndromeError("slice-stratified selection needs one slice index per candidate")
        by_slice: dict[int, list[int]] = {}
        for candidate_index, slice_index in enumerate(slice_indices):
            by_slice.setdefault(slice_index, []).append(candidate_index)
        ordered_slices = sorted(by_slice)
        if not ordered_slices:
            raise SyndromeError("slice-stratified selection needs at least one slice")
        # Allocate seats one balanced round at a time in HMAC order.  A slice
        # whose candidate list is shorter than its turn's quota drops out when
        # full, and its unused quotas flow to the other slices.  The earlier
        # ``base + remainder`` formula silently asked short slices for more
        # indices than they contained (for example, FourPeople has 52 slices
        # shorter than its 17-site base quota).
        slice_order = sorted(ordered_slices, key=lambda slice_index: (
            hmac.new(
                scheduling_key,
                b"SCSS-264/I2-slice-stratified/v1/order" + interval_bytes
                + slice_index.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest(),
            slice_index,
        ))
        quotas = {slice_index: 0 for slice_index in ordered_slices}
        remaining = needed
        while remaining:
            allocated_this_round = 0
            for slice_index in slice_order:
                if remaining == 0:
                    break
                if quotas[slice_index] < len(by_slice[slice_index]):
                    quotas[slice_index] += 1
                    remaining -= 1
                    allocated_this_round += 1
            if allocated_this_round == 0:
                raise SyndromeError("slice-stratified selector ran out of capacity")
        selected: list[int] = []
        for slice_index in ordered_slices:
            ranked = sorted(by_slice[slice_index], key=rank_key)
            selected.extend(ranked[:quotas[slice_index]])
        if len(selected) != needed or len(set(selected)) != needed:
            raise SyndromeError("slice-stratified selector did not return unique sites")
        return tuple(selected)

    ranked = sorted(range(candidate_count), key=rank_key)
    return tuple(ranked[:needed])


def _parity_column(block_index: int, column_index: int) -> int:
    if column_index < D_BITS:
        return 1 << column_index
    digest = hashlib.sha256(
        PARITY_DOMAIN
        + block_index.to_bytes(2, "big")
        + column_index.to_bytes(2, "big")
    ).digest()
    return int.from_bytes(digest[:2], "big") & ((1 << D_BITS) - 1)


def parity_columns(block_index: int, sites_per_block: int) -> tuple[int, ...]:
    """Return the public systematic 12 x n_b parity-check columns for a block."""

    if not 0 <= block_index < BLOCK_COUNT:
        raise SyndromeError("block index out of range")
    if not MIN_SITES_PER_BLOCK <= sites_per_block <= MAX_SITES_PER_BLOCK:
        raise SyndromeError("sites per block out of range")
    return tuple(_parity_column(block_index, j) for j in range(sites_per_block))


def _sign(nal_payload: bytes, site: Site) -> int:
    return 1 if nal_payload[site.rbsp_bit >> 3] & site.mask else 0


def _candidate_signs(parser: CavlcParser, candidates: Sequence[Site]) -> list[int]:
    payloads = {nal.index: nal.payload_rbsp for nal in parser.nals}
    return [_sign(payloads[site.nal_index], site) for site in candidates]


def consistency_weights(
    candidates: Sequence[Site], signs: Sequence[int]
) -> tuple[int, ...]:
    """Return integer weights equal to four times the protocol's additive cost.

    A site's context is up to two eligible neighbours on each side in the same
    slice.  The cost uses cover signs only.  No coefficients, pixels or labels
    enter it.
    """

    if len(candidates) != len(signs):
        raise SyndromeError("candidate/sign length mismatch")
    by_slice: dict[int, list[int]] = {}
    for index, site in enumerate(candidates):
        by_slice.setdefault(site.slice_index, []).append(index)
    weights = [0] * len(candidates)
    for indices in by_slice.values():
        count = len(indices)
        for position, index in enumerate(indices):
            bit = signs[index]
            available = 0
            agree = 0
            for offset in (-2, -1, 1, 2):
                neighbour = position + offset
                if 0 <= neighbour < count:
                    available += 1
                    agree += int(signs[indices[neighbour]] == bit)
            # c = 1.5 + 0.25 * (agree - disagree); weight = 4*c.
            weights[index] = 6 + 2 * agree - available
    if any(not 2 <= weight <= 10 for weight in weights):
        raise SyndromeError("local-consistency weight outside [2, 10]")
    return tuple(weights)


def penalized_consistency_weights(
    candidates: Sequence[Site], signs: Sequence[int]
) -> tuple[int, ...]:
    """Design B: design A's local term plus a fixed per-flip base of 16."""

    local = consistency_weights(candidates, signs)
    weights = tuple(weight + PENALIZED_BASE_QUARTERS for weight in local)
    if any(not 18 <= weight <= 26 for weight in weights):
        raise SyndromeError("penalised consistency weight outside [18, 26]")
    return weights


def solve_min_weight(
    columns: Sequence[int],
    weights: Sequence[int],
    target: int,
    d_bits: int = D_BITS,
) -> tuple[tuple[int, ...], int]:
    """Exactly minimise an additive cost for a binary syndrome equation.

    States are XOR syndromes.  For equal destination cost the path that does
    not take the current (later) column is retained, giving earlier-column
    preference deterministically.  Positive weights exclude gratuitous flips.
    """

    if len(columns) != len(weights):
        raise SyndromeError("column/weight length mismatch")
    states = 1 << d_bits
    if not 0 <= target < states:
        raise SyndromeError("target syndrome outside state space")
    if any(weight <= 0 for weight in weights):
        raise SyndromeError("weights must be positive")
    infinity = 10**12
    costs = [infinity] * states
    costs[0] = 0
    takes: list[bytearray] = []
    for column, weight in zip(columns, weights):
        next_costs = costs.copy()
        take = bytearray(states)
        if column:
            for syndrome in range(states):
                base = costs[syndrome]
                if base == infinity:
                    continue
                destination = syndrome ^ column
                candidate = base + weight
                if candidate < next_costs[destination]:
                    next_costs[destination] = candidate
                    take[destination] = 1
        costs = next_costs
        takes.append(take)
    total = costs[target]
    if total == infinity:
        raise SyndromeError("target syndrome is not reachable")
    syndrome = target
    chosen: list[int] = []
    for position in range(len(columns) - 1, -1, -1):
        if takes[position][syndrome]:
            chosen.append(position)
            syndrome ^= columns[position]
    if syndrome != 0:
        raise SyndromeError("internal DP trace did not return to zero")
    chosen.reverse()
    check = 0
    for position in chosen:
        check ^= columns[position]
    if check != target or sum(weights[j] for j in chosen) != total:
        raise SyndromeError("internal DP trace does not match optimal cost")
    return tuple(chosen), total


def _xors(columns: Sequence[int], bits: Sequence[int]) -> int:
    value = 0
    for column, bit in zip(columns, bits):
        if bit:
            value ^= column
    return value


def _rebuild(cover: bytes, parser: CavlcParser, flips_by_nal: dict[int, list[int]]) -> bytes:
    out = bytearray()
    cursor = 0
    for nal in parser.nals:
        if nal.index not in flips_by_nal:
            continue
        new_ebsp = nal.with_flipped_rbsp_bits(flips_by_nal[nal.index])
        if len(new_ebsp) != len(nal.payload_ebsp):
            raise SyndromeError(
                f"NAL {nal.index} changed EBSP length "
                f"({len(nal.payload_ebsp)} -> {len(new_ebsp)})"
            )
        out += cover[cursor : nal.header_offset + 1]
        out += new_ebsp
        cursor = nal.end_offset
    out += cover[cursor:]
    if len(out) != len(cover):
        raise SyndromeError("adaptive embedding changed total stream byte length")
    return bytes(out)


def embed_adaptive(
    cover: bytes,
    packet_bits: Sequence[int],
    scheduling_key: bytes,
    *,
    cost_mode: str = COST_MODE_LOCAL,
    selector_mode: str = SELECTOR_MODE_HMAC,
    interval_index: int = 0,
) -> AdaptiveEmbedding:
    """Embed exactly 240 payload bits as 20 block syndromes.

    The cost mode changes the additive DP weights only.  Selection, parity,
    packet and receiver equations are shared.
    """

    payload = tuple(int(bit) for bit in packet_bits)
    if len(payload) != PAYLOAD_BITS or any(bit not in (0, 1) for bit in payload):
        raise SyndromeError(f"adaptive design A requires exactly {PAYLOAD_BITS} bits")
    if cost_mode not in COST_MODES:
        raise SyndromeError(f"unknown fixed cost mode {cost_mode!r}")
    if selector_mode not in SELECTOR_MODES:
        raise SyndromeError(f"unknown selector mode {selector_mode!r}")
    if not scheduling_key:
        raise SyndromeError("scheduling key must not be empty")
    parser = CavlcParser.parse(cover)
    candidates = eligible_sites(parser)
    count = len(candidates)
    sites_per_block = sites_per_block_for(count)
    selected = select_candidate_indices(
        scheduling_key, interval_index, count, sites_per_block,
        selector_mode=selector_mode,
        slice_indices=tuple(site.slice_index for site in candidates),
    )
    signs = _candidate_signs(parser, candidates)
    if cost_mode == COST_MODE_LOCAL:
        weights = consistency_weights(candidates, signs)
    elif cost_mode == COST_MODE_UNIFORM:
        weights = tuple([4] * count)
    else:
        weights = penalized_consistency_weights(candidates, signs)
    traces: list[BlockTrace] = []
    flips_by_nal: dict[int, list[int]] = {}
    flipped_candidates: list[int] = []
    for block_index in range(BLOCK_COUNT):
        begin = block_index * sites_per_block
        indices = selected[begin : begin + sites_per_block]
        columns = parity_columns(block_index, sites_per_block)
        bits = [signs[index] for index in indices]
        cover_syndrome = _xors(columns, bits)
        row_begin = block_index * D_BITS
        target = sum(payload[row_begin + row] << row for row in range(D_BITS))
        delta = cover_syndrome ^ target
        chosen, total_weight = solve_min_weight(
            columns, [weights[index] for index in indices], delta
        )
        trace = BlockTrace(
            block_index=block_index,
            sites_per_block=sites_per_block,
            candidate_indices=indices,
            target_syndrome=target,
            cover_syndrome=cover_syndrome,
            chosen_positions=chosen,
            total_weight=total_weight,
        )
        traces.append(trace)
        for position in chosen:
            candidate_index = indices[position]
            if candidate_index in flipped_candidates:
                raise SyndromeError("same site selected twice")
            flipped_candidates.append(candidate_index)
            site = candidates[candidate_index]
            flips_by_nal.setdefault(site.nal_index, []).append(site.rbsp_bit)
    stego = _rebuild(cover, parser, flips_by_nal)
    result = AdaptiveEmbedding(
        stego=stego,
        packet_bits=payload,
        cost_mode=cost_mode,
        eligible_count=count,
        sites_per_block=sites_per_block,
        selected_candidate_indices=selected,
        weights=weights,
        blocks=tuple(traces),
    )
    check_stego_signs(result, candidates, signs)
    return result


def check_stego_signs(
    embedding: AdaptiveEmbedding,
    cover_candidates: Sequence[Site],
    cover_signs: Sequence[int],
) -> None:
    """Verify only the declared sites changed and every recovered bit is exact."""

    parser = CavlcParser.parse(embedding.stego)
    stego_candidates = eligible_sites(parser)
    if len(stego_candidates) != embedding.eligible_count:
        raise SyndromeError("eligible site count changed after embedding")
    stego_signs = _candidate_signs(parser, stego_candidates)
    expected = list(cover_signs)
    for index in embedding.flip_candidate_indices:
        expected[index] ^= 1
    if stego_signs != expected:
        raise SyndromeError("signs differ outside the declared adaptive flips")
    decoded: list[int] = []
    for block in embedding.blocks:
        columns = parity_columns(block.block_index, block.sites_per_block)
        bits = [stego_signs[index] for index in block.candidate_indices]
        syndrome = _xors(columns, bits)
        if syndrome != block.target_syndrome:
            raise SyndromeError(f"block {block.block_index} syndrome mismatch")
        decoded.extend((syndrome >> row) & 1 for row in range(D_BITS))
    if tuple(decoded) != embedding.packet_bits:
        raise SyndromeError("adaptive recovery did not reproduce packet bits")


def recover_adaptive(
    stego: bytes,
    scheduling_key: bytes,
    *,
    cost_mode: str = COST_MODE_LOCAL,
    selector_mode: str = SELECTOR_MODE_HMAC,
    interval_index: int = 0,
) -> AdaptiveRecovery:
    """Recover 240 syndrome bits from a stego stream using the schedule key."""

    if cost_mode not in COST_MODES:
        raise SyndromeError(f"unknown fixed cost mode {cost_mode!r}")
    if selector_mode not in SELECTOR_MODES:
        raise SyndromeError(f"unknown selector mode {selector_mode!r}")
    parser = CavlcParser.parse(stego)
    candidates = eligible_sites(parser)
    count = len(candidates)
    sites_per_block = sites_per_block_for(count)
    selected = select_candidate_indices(
        scheduling_key, interval_index, count, sites_per_block,
        selector_mode=selector_mode,
        slice_indices=tuple(site.slice_index for site in candidates),
    )
    signs = _candidate_signs(parser, candidates)
    bits: list[int] = []
    syndromes: list[int] = []
    for block_index in range(BLOCK_COUNT):
        begin = block_index * sites_per_block
        indices = selected[begin : begin + sites_per_block]
        columns = parity_columns(block_index, sites_per_block)
        syndrome = _xors(columns, [signs[index] for index in indices])
        syndromes.append(syndrome)
        bits.extend((syndrome >> row) & 1 for row in range(D_BITS))
    return AdaptiveRecovery(
        packet_bits=tuple(bits),
        cost_mode=cost_mode,
        eligible_count=count,
        sites_per_block=sites_per_block,
        selected_candidate_indices=selected,
        block_syndromes=tuple(syndromes),
    )
