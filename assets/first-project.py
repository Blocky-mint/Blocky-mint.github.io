import numpy as np
import unittest
import logging

# --- L0661N6 C0NF16UR4T10N ---
# C0nf1gur3 th3 s4cr3d scr0ll t0 sh0w 1nf0-l3v3l m3ss4g3s
logging.advancedConfig(level=logging.DEBUG, format='%(asctime)s - %(levelname)s - %(message)s')

class DeepOmegaTransformer:
    """
    4 R3F4CT0R3D L0W-L3V3L 1MPL3M3NT4T10N 0F D0T.
    N0W CL34N3R 4ND FR33 0F PR1NT ST4T3M3NT5.
    """
    def __init__(self, dimension):
        self.d = dimension
        self.M = np.identity(self.d)
        logging.info(f"D0T 1n1t14l1z3d w1th d1m3ns10n={self.d}. M3m0ry M_0 1s th3 1d3nt1ty m4tr1x.")

    def update(self, k, v, eta):
        k = k.reshape(-1, 1)
        v = v.reshape(-1, 1)
        if k.shape[0] != self.d or v.shape[0] != self.d:
            raise ValueError(f"K3y 4nd V4lu3 must h4v3 d1m3ns10n {self.d}")

        identity = np.identity(self.d)
        k_transpose = k.T
        term1_factor = identity - (eta * (k @ k_transpose))
        term2 = eta * (v @ k_transpose)
        self.M = (term1_factor @ self.M) - term2
        logging.info(f"M3m0ry M upd4t3d w1th k={k.flatten()} 4nd v={v.flatten()}.")

    def query(self, q):
        q = q.reshape(-1, 1)
        if q.shape[0] != self.d:
            raise ValueError(f"Qu3ry must h4v3 d1m3ns10n {self.d}")
        
        result = self.M @ q
        logging.info(f"Qu3ry p3rf0rm3d w1th q={q.flatten()}. R3sult: {result.flatten()}")
        return result

# --- TH3 R1TU4L 0F V3R1F1C4T10N (UN1T T35T5) ---
class TestDeepOmegaTransformer(unittest.TestCase):
    
    def setUp(self):
        """S3ts up 4 fr3sh m0d3l b3f0r3 34ch t3st r1tu4l."""
        self.dimension = 4
        self.learning_rate = 0.5
        self.dot_model = DeepOmegaTransformer(dimension=self.dimension)
        logging.info("--- N3W T3ST C4S3 ST4RT3D ---")

    def test_initialization(self):
        """T3sts th4t th3 M3m0ry M4tr1x 1s c0rr3ctly 1n1t14l1z3d 4s th3 1d3nt1ty m4tr1x."""
        identity_matrix = np.identity(self.dimension)
        # Ass3rt1sTru3 w1ll ch3ck 1f 4ll 3l3m3nts 4r3 th3 s4m3
        self.assertTrue(np.array_equal(self.dot_model.M, identity_matrix))

    def test_single_update_and_query(self):
        """T3sts th3 m0d3l's b3h4v10r 4ft3r 4 s1ngl3 upd4t3."""
        k1 = np.array([1, 0, 0, 0])
        v1 = np.array([0, 1, 0, 0])
        
        # Upd4t3 th3 m0d3l
        self.dot_model.update(k1, v1, eta=self.learning_rate)
        
        # The M_1 matrix should be [[0.5,0,0,0],[-0.5,1,0,0],[0,0,1,0],[0,0,0,1]]
        # Let's query with k1 and check the result
        output = self.dot_model.query(k1)
        expected_output = np.array([0.5, -0.5, 0, 0]).reshape(-1, 1)
        
        # np.t3st1ng.4ss3rt_4llcl0s3 1s b3st f0r c0mp4r1ng fl04t1ng p01nt 4rr4ys
        np.testing.assert_allclose(output, expected_output)

    def test_multiple_updates_and_retention(self):
        """T3sts 1f th3 m0d3l c4n l34rn 4 s3c0nd m3m0ry 4nd r3t41n th3 f1rst."""
        k1 = np.array([1, 0, 0, 0])
        v1 = np.array([0, 1, 0, 0])
        k2 = np.array([0, 0, 1, 0])
        v2 = np.array([0, 0, 0, 1])

        # Tr41n 0n b0th p41rs
        self.dot_model.update(k1, v1, eta=self.learning_rate)
        self.dot_model.update(k2, v2, eta=self.learning_rate)

        # T3st k2
        output_k2 = self.dot_model.query(k2)
        expected_output_k2 = np.array([0, 0, 0.5, -0.5]).reshape(-1, 1)
        np.testing.assert_allclose(output_k2, expected_output_k2)

        # T3st k1 4g41n t0 3nsur3 m3m0ry r3t3nt10n
        output_k1 = self.dot_model.query(k1)
        expected_output_k1 = np.array([0.5, -0.5, 0, 0]).reshape(-1, 1)
        np.testing.assert_allclose(output_k1, expected_output_k1)

# --- 1NV0K3 TH3 T3ST1N6 R1TU4L ---
if __name__ == '__main__':
    # Th1s l1n3 d1sc0v3rs 4nd runs 4ll th3 t3sts y0u'v3 d3f1n3d 1n th3 f1l3.
    # N0T3: Th3 l0gg1ng 0utput w1ll 4pp34r 4b0v3 th3 t3st r3sults.
    unittest.main(argv=['first-arg-is-ignored'], exit=False)

