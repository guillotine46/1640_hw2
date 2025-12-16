from phe import paillier
import random

class PrivateSetMembershipClient:  
    def __init__(self, query):
        self.query = query
        self.public_key = None
        self.private_key = None
        
    def generate_keys(self, key_size=2048):
        self.public_key, self.private_key = paillier.generate_paillier_keypair(
            n_length=key_size
        )
        return self.public_key
    
    def encrypt_query(self):
        encrypted_query = self.public_key.encrypt(self.query)
        return encrypted_query
    
    def check_membership(self, encrypted_result):
        decrypted_value = self.private_key.decrypt(encrypted_result)
        
        return decrypted_value == 0


class PrivateSetMembershipServer: 
    def __init__(self, dataset):
        self.dataset = dataset
        self.public_key = None
        
    def receive_public_key(self, public_key):
        self.public_key = public_key
    
    def compute_polynomial_coefficients(self):
        n = len(self.dataset)
        coeffs = [1]

        for s_i in self.dataset:       
            new_coeffs = [0] * (len(coeffs) + 1)

            for k in range(len(coeffs)):
                new_coeffs[k + 1] += coeffs[k]

            for k in range(len(coeffs)):
                new_coeffs[k] -= coeffs[k] * s_i
            
            coeffs = new_coeffs
        
        return coeffs
    
    def compute_encrypted_polynomial(self, encrypted_query):
        coeffs = self.compute_polynomial_coefficients()
        n = len(coeffs) - 1 
        encrypted_powers = [self.public_key.encrypt(1)]
        encrypted_powers.append(encrypted_query)
        
        raise NotImplementedError(
            "This method requires encrypted powers from client. "
            "See compute_encrypted_polynomial_with_powers() instead."
        )
    
    def compute_encrypted_polynomial_with_powers(self, encrypted_powers):
        coeffs = self.compute_polynomial_coefficients()
        result = self.public_key.encrypt(0)

        for i, a_i in enumerate(coeffs):
            if a_i != 0:  
                term = encrypted_powers[i] * a_i 
                result = result + term
        
        return result
    
    def apply_blinding_factor(self, encrypted_polynomial):
        r = random.randint(1, 10**10)
        blinded_result = encrypted_polynomial * r
        
        return blinded_result
    
    def process_query(self, encrypted_powers):
        encrypted_poly = self.compute_encrypted_polynomial_with_powers(encrypted_powers)
        blinded_result = self.apply_blinding_factor(encrypted_poly)
        
        return blinded_result


def run_protocol_demo():
    print("=" * 80)
    print("Private Set-Membership Test Protocol Demo")
    print("=" * 80)
    print()

    server_dataset = [10, 25, 42, 73, 91]
    client_query = 42 
    
    print(f"Server's dataset S: {server_dataset}")
    print(f"Client's private query c: {client_query}")
    print(f"Expected result: c ∈ S = {client_query in server_dataset}")
    print()

    print("Step 1: Initializing client and server...")
    client = PrivateSetMembershipClient(query=client_query)
    server = PrivateSetMembershipServer(dataset=server_dataset)
    print()

    print("Step 2: Client generates Paillier key pair...")
    public_key = client.generate_keys(key_size=2048)
    server.receive_public_key(public_key)
    print(f"  Key generation complete (key size: 2048 bits)")
    print()

    print("Step 3: Client encrypts query c and its powers...")
    encrypted_query = client.encrypt_query()

    n = len(server_dataset)
    encrypted_powers = [public_key.encrypt(1)]  
    
    c_power = client_query
    encrypted_powers.append(public_key.encrypt(c_power)) 
    
    for i in range(2, n + 1):
        c_power = c_power * client_query 
        encrypted_powers.append(public_key.encrypt(c_power)) 
    
    print(f"  Encrypted query and {n} powers of c")
    print(f"  Sending to server: E_pk(1), E_pk(c), E_pk(c^2), ..., E_pk(c^{n})")
    print()

    print("Step 4: Server computes polynomial P_S(x) in standard form...")
    coeffs = server.compute_polynomial_coefficients()
    print(f"  Polynomial coefficients (a_0, a_1, ..., a_{n}): {coeffs}")
    print()
    
    print("Step 5: Server evaluates E_pk(P_S(c)) using encrypted powers...")
    print("Step 6: Server applies random blinding factor r...")
    encrypted_result = server.process_query(encrypted_powers)
    print(f"  Computed R = E_pk(r · P_S(c))")
    print(f"  Sending R back to client")
    print()

    print("Step 7: Client decrypts R and checks membership...")
    is_member = client.check_membership(encrypted_result)
    print(f"  Decrypted value: {'0 (indicating membership)' if is_member else 'non-zero (not a member)'}")
    print(f"  Result: c {'∈' if is_member else '∉'} S")
    print()
    
    print("=" * 80)
    print(f"Protocol Result: {'SUCCESS' if is_member == (client_query in server_dataset) else 'FAILURE'}")
    print("=" * 80)
    print()

    print("\n" + "=" * 80)
    print("Testing with query NOT in dataset...")
    print("=" * 80)
    print()
    
    client_query_2 = 99
    client_2 = PrivateSetMembershipClient(query=client_query_2)
    
    print(f"Client's private query c: {client_query_2}")
    print(f"Expected result: c ∈ S = {client_query_2 in server_dataset}")
    print()
    
    public_key_2 = client_2.generate_keys(key_size=2048)
    server.receive_public_key(public_key_2)
 
    encrypted_powers_2 = [public_key_2.encrypt(1)]
    c_power = client_query_2
    encrypted_powers_2.append(public_key_2.encrypt(c_power))
    
    for i in range(2, n + 1):
        c_power = c_power * client_query_2
        encrypted_powers_2.append(public_key_2.encrypt(c_power))
    
    encrypted_result_2 = server.process_query(encrypted_powers_2)
    is_member_2 = client_2.check_membership(encrypted_result_2)
    
    print(f"Result: c {'∈' if is_member_2 else '∉'} S")
    print(f"Protocol Result: {'SUCCESS' if is_member_2 == (client_query_2 in server_dataset) else 'FAILURE'}")
    print()


if __name__ == "__main__":
    run_protocol_demo()