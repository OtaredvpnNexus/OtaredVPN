package io.otared.vpn.data

import kotlinx.coroutines.flow.MutableStateFlow

/**
 * A [MutableStateFlow] of a list, usable directly where a
 * `StateFlow<List<T>>` is expected (the stores assign whole lists — no
 * per-item updates — so the plain list flow is the whole API).
 */
typealias MutableStateFlowList<T> = MutableStateFlow<List<T>>
