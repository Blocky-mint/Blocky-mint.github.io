#!/usr/bin/env python3
"""
Google JAX implementation of DeepOmegaTransformer (Delta-Rule fast weights)
with automatic pure-NumPy fallback when running on CPUs without AVX support.
"""

from __future__ import annotations

from functools import partial
import logging
import logging.config
from typing import NamedTuple
import unittest

import numpy as np

LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "detailed": {
            "format": "%(asctime)s | %(levelname)-8s | %(name)s:%(lineno)d | %(message)s"
        }
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "level": "INFO",
            "formatter": "detailed",
        }
    },
    "loggers": {
        "DeepOmegaJAX": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        }
    },
}

logging.config.dictConfig(LOGGING_CONFIG)
logger = logging.getLogger("DeepOmegaJAX")

try:
    import jax
    import jax.numpy as jnp

    USING_JAX = True
except (ImportError, RuntimeError) as exc:
    USING_JAX = False
    logger.warning(
        "JAX unavailable on this host (%s). Falling back to NumPy backend.",
        exc,
    )
    jnp = np

    class _FallbackJax:
        Array = np.ndarray

        @staticmethod
        def jit(fn=None, **_kwargs):
            return (lambda f: f) if fn is None else fn

        @staticmethod
        def vmap(fn, in_axes=(None, 0)):
            def _mapped(a, b):
                return np.stack([fn(a, row) for row in b], axis=0)
            return _mapped

        class lax:
            @staticmethod
            def scan(fn, init, xs):
                carry = init
                outs = []
                for step_items in zip(*xs):
                    carry, y = fn(carry, step_items)
                    outs.append(y)
                return carry, np.stack(outs, axis=0)

        @staticmethod
        def value_and_grad(fn):
            def _vg(x):
                x_arr = np.asarray(x, dtype=np.float32)
                val = fn(x_arr)
                eps = 1e-4
                grad = np.zeros_like(x_arr, dtype=np.float32)
                for i in range(x_arr.size):
                    xp = x_arr.copy()
                    xm = x_arr.copy()
                    xp.flat[i] += eps
                    xm.flat[i] -= eps
                    grad.flat[i] = (fn(xp) - fn(xm)) / (2.0 * eps)
                return val, grad
            return _vg

    jax = _FallbackJax()


class OmegaState(NamedTuple):
    M: jax.Array


@partial(jax.jit, static_argnums=(0,))
def init_state(dimension: int) -> OmegaState:
    return OmegaState(M=jnp.eye(dimension, dtype=jnp.float32))


@jax.jit
def delta_update(
    state: OmegaState,
    k: jax.Array,
    v: jax.Array,
    eta: jax.Array | float,
) -> OmegaState:
    """Right-multiplied Delta-Rule update: M(I - eta k k^T) + eta v k^T."""
    d = state.M.shape[0]
    k_vec = jnp.asarray(k, dtype=state.M.dtype).reshape((d,))
    v_vec = jnp.asarray(v, dtype=state.M.dtype).reshape((d,))
    lr = jnp.asarray(eta, dtype=state.M.dtype)

    proj = jnp.eye(d, dtype=state.M.dtype) - lr * jnp.outer(k_vec, k_vec)
    next_M = (state.M @ proj) + lr * jnp.outer(v_vec, k_vec)
    return OmegaState(M=next_M)


@jax.jit
def query_memory(state: OmegaState, q: jax.Array) -> jax.Array:
    d = state.M.shape[0]
    q_vec = jnp.asarray(q, dtype=state.M.dtype).reshape((d,))
    return state.M @ q_vec


batch_query = jax.jit(jax.vmap(query_memory, in_axes=(None, 0)))


@jax.jit
def scan_updates(
    state: OmegaState,
    ks: jax.Array,
    vs: jax.Array,
    etas: jax.Array,
) -> tuple[OmegaState, jax.Array]:
    """Sequence update using jax.lax.scan returning final state and per-step recalls."""

    def _step(carry: OmegaState, step_in: tuple[jax.Array, jax.Array, jax.Array]):
        k_t, v_t, eta_t = step_in
        next_carry = delta_update(carry, k_t, v_t, eta_t)
        recalled = query_memory(next_carry, k_t)
        return next_carry, recalled

    return jax.lax.scan(_step, state, (ks, vs, etas))


@jax.jit
def trajectory_loss_and_grad(
    etas: jax.Array,
    init: OmegaState,
    ks: jax.Array,
    vs: jax.Array,
) -> tuple[jax.Array, jax.Array]:
    """Differentiate retrieval MSE after a full sequence rollout w.r.t. learning rates."""

    def _loss(lr_seq: jax.Array) -> jax.Array:
        final_state, _ = scan_updates(init, ks, vs, lr_seq)
        preds = batch_query(final_state, ks)
        return 0.5 * jnp.mean((preds - vs) ** 2)

    return jax.value_and_grad(_loss)(etas)


class DeepOmegaTransformer:
    """Ergonomic wrapper around pure JIT-compiled JAX kernels (or NumPy fallback)."""

    def __init__(self, dimension: int) -> None:
        if dimension <= 0:
            raise ValueError("dimension must be positive")
        self.d = dimension
        self.state = init_state(dimension)
        logger.info("Initialized DeepOmegaTransformer (d=%d, jax=%s)", self.d, USING_JAX)

    def _validate_vec(self, x, name: str) -> jax.Array:
        arr = jnp.asarray(x, dtype=jnp.float32)
        if arr.shape == (self.d,):
            return arr
        if arr.shape == (self.d, 1):
            return arr.reshape((self.d,))
        raise ValueError(f"{name} must have shape ({self.d},) or ({self.d}, 1); got {arr.shape}")

    def update(self, k, v, eta: float) -> None:
        k_arr = self._validate_vec(k, "k")
        v_arr = self._validate_vec(v, "v")
        self.state = delta_update(self.state, k_arr, v_arr, eta)

    def query(self, q) -> jax.Array:
        q_arr = self._validate_vec(q, "q")
        return query_memory(self.state, q_arr)


class TestDeepOmegaJAX(unittest.TestCase):
    def setUp(self) -> None:
        self.d = 4
        self.model = DeepOmegaTransformer(self.d)

    def test_init_identity(self) -> None:
        np.testing.assert_allclose(self.model.state.M, np.eye(self.d), atol=1e-6)

    def test_single_update_positive_direction(self) -> None:
        self.model.update([1, 0, 0, 0], [0, 1, 0, 0], eta=0.5)
        out = np.asarray(self.model.query([1, 0, 0, 0]))
        np.testing.assert_allclose(out, [0.5, 0.5, 0.0, 0.0], atol=1e-5)

    def test_value_overlap_retention(self) -> None:
        k1, v1 = [1, 0, 0, 0], [0, 1, 0, 0]
        k2, v2 = [0, 1, 0, 0], [0, 0, 1, 0]
        self.model.update(k1, v1, eta=1.0)
        self.model.update(k2, v2, eta=1.0)
        np.testing.assert_allclose(np.asarray(self.model.query(k1)), v1, atol=1e-5)
        np.testing.assert_allclose(np.asarray(self.model.query(k2)), v2, atol=1e-5)

    def test_lax_scan_and_vmap_equivalence(self) -> None:
        ks = jnp.array([[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0]], dtype=jnp.float32)
        vs = jnp.array([[0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]], dtype=jnp.float32)
        etas = jnp.array([1.0, 1.0, 1.0], dtype=jnp.float32)

        scanned_state, _ = scan_updates(init_state(self.d), ks, vs, etas)
        for k, v, eta in zip(ks, vs, etas):
            self.model.update(k, v, float(eta))

        np.testing.assert_allclose(np.asarray(scanned_state.M), np.asarray(self.model.state.M), atol=1e-5)
        batched = batch_query(scanned_state, ks)
        np.testing.assert_allclose(np.asarray(batched), np.asarray(vs), atol=1e-5)

    def test_autograd_through_scan(self) -> None:
        ks = jnp.array([[1, 0, 0, 0], [0, 0, 1, 0]], dtype=jnp.float32)
        vs = jnp.array([[0, 1, 0, 0], [0, 0, 0, 1]], dtype=jnp.float32)
        etas = jnp.array([0.5, 0.5], dtype=jnp.float32)
        loss, grads = trajectory_loss_and_grad(etas, init_state(self.d), ks, vs)
        self.assertGreater(float(loss), 0.0)
        self.assertTrue(np.all(np.asarray(grads) < 0.0))


if __name__ == "__main__":
    unittest.main(argv=["ignored"], exit=False)
