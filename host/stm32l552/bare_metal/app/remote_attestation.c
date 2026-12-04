#include "remote_attestation.h"
#include "umbra_uart.h"

#define ENCLAVE_CODE __attribute__((section(".app.enclave_code")))

int relying_party() ENCLAVE_CODE;
int receive(uint8_t evidence[MAX_PK_SIZE], uint16_t* evidence_dim, uint8_t attester_mac_address[6], uint8_t router_mac_address[6]) ENCLAVE_CODE;
void verifier(attestation_result_type* attestation, uint8_t* frame, uint16_t frame_dim) ENCLAVE_CODE;
void extracting_frame(uint8_t* frame, uint16_t frame_dim, uint8_t* claims, uint8_t* lenght_claims, uint8_t* signature) ENCLAVE_CODE;
void create_ethernet_pk(uint8_t*, uint8_t*, uint8_t*, uint8_t*, uint8_t) ENCLAVE_CODE;
void extract_eth(uint8_t src_mac_address[6], uint8_t* evidence, uint16_t evidence_dim, uint8_t* frame, uint16_t* frame_dim) ENCLAVE_CODE;
void checking_registration() ENCLAVE_CODE;
uint8_t check_signature(uint8_t, uint8_t*, uint8_t*) ENCLAVE_CODE;
int check_apprasial_policy_verifier(uint8_t*) ENCLAVE_CODE;
int check_apprasial_policy_relying_party(attestation_result_type) ENCLAVE_CODE;
void save_attester(uint8_t register_auth_attester[][6], uint8_t* src_mac_address, int* count_register) ENCLAVE_CODE;
void *memcpy(void *dest, const void *src, size_t count) ENCLAVE_CODE;


int relying_party() {

 	uint8_t evidence[MAX_PK_SIZE];
    uint8_t control_pk[CONTROL_PK_DIM];
 	uint16_t evidence_dim;
 	uint8_t frame[MAX_FRAME_SIZE];
 	uint16_t frame_dim;
 	uint8_t src_mac_address[6];

 	reference_values_verifier ref_verifier;
	ref_verifier.os[0] = 'L';
	ref_verifier.os[1] = 'i';
	ref_verifier.os[2] = 'n';
	ref_verifier.os[3] = 'u';
	ref_verifier.os[4] = 'x';

 	attestation_result_type attestation;
	int failure;

	uint8_t router_mac_address[6];
	router_mac_address[0] = 0x00;
	router_mac_address[1] = 0x1A;
	router_mac_address[2] = 0x2B;
	router_mac_address[3] = 0x3C;
	router_mac_address[4] = 0x4D;
	router_mac_address[5] = 0x5E;

	/* Saving attester_mac_address*/
	uint8_t attester_mac_address[6];

	/* Object containing authorized nodes, this is just a simple impelmentation */
	int count_register = 0;
	uint8_t register_auth_attester[2][6];

   umbra_uart_claim();

   //while (1) {

		if(receive(evidence, &evidence_dim, attester_mac_address, router_mac_address) == CORRECT_COMMUNICATION) {
			extract_eth(src_mac_address, evidence, evidence_dim, frame, &frame_dim);

			// if lenght(frame) == 1 -> is a dhcp service request, so a registration checking has to be done
			if(sizeof(uint8_t) * frame_dim == 1) {
				checking_registration();
			} else {

				/* Starts Verifier */
				verifier(&attestation, frame, frame_dim);

				/* Return to Relying Party */
				uint8_t pk[23];
				if(attestation.validity_signature == VALID_SIGNATURE) {
					if(check_apprasial_policy_relying_party(attestation) == VALID_POLICY_RELYING_PARTY) {

					save_attester(register_auth_attester, src_mac_address, &count_register);

					int to_send = ATTESTER_REGISTERED;
					create_ethernet_pk(pk, src_mac_address, router_mac_address, (uint8_t*) &to_send, sizeof(int));
					//HAL_UART_Transmit(&hlpuart1, pk, 19, 5000);
                    umbra_uart_write(pk, 19);
				} else {
					int to_send = INVALID_POLCY_VERIFIER;
					create_ethernet_pk(pk, src_mac_address, router_mac_address, (uint8_t*) &to_send, sizeof(int));
					//HAL_UART_Transmit(&hlpuart1, pk, 19, 5000);
                    umbra_uart_write(pk, 19);
				}
				} else {
					int to_send = INVALID_SIGNATURE;
					create_ethernet_pk(pk, src_mac_address, router_mac_address, (uint8_t*) &to_send, sizeof(int));
					//HAL_UART_Transmit(&hlpuart1, pk, 19, 5000);
                    umbra_uart_write(pk, 19);
				}
		}
	}
  //}
  
  umbra_uart_release();
  return 0;
}


/*
 * @brief Saves the mac_address of valid attesters
 * */

void save_attester(uint8_t register_auth_attester[][6], uint8_t* src_mac_address, int* count_register) {
	/* Comparing with already registered nodes */
	memcpy(register_auth_attester[*count_register], src_mac_address, 6);
	*(count_register)++;
}
/*
 * @brief Checks the apprasial policy of the relying party
 * @param attestation
 * @retVal VALID_POLICY_RELYING_PARTY or INVALID_POLICY_RELYING_PARTY based from check
 * */
int check_apprasial_policy_relying_party(attestation_result_type attestation) {
	//Todo
	return VALID_POLICY_RELYING_PARTY;

}

/*
 * @brief Checks tha apprasial policy of the verifier
 * @param claims
 * @retVal VALID_POLICY_VERIFIER or INVALID_POLCY_VERIFIER based from check
 * */
int check_apprasial_policy_verifier(uint8_t* claims) {
	//Todo
	return VALID_POLICY_VERIFIER;
}

/*
 * @brief Checks signature, evaluating authentication and integrity of the recevie packet
 * @retVal 1 if valid
 * @retVal 0 if not valid
 * */
uint8_t check_signature(uint8_t lenght_claims, uint8_t* claims, uint8_t* signature) {
	//Todo
	return 1;
}

void checking_registration() {
	//Todo
	return;
}

/*
 * @brief Checks if the evidence is valid, checks the signature and use the assigned policy
 * @retVal NULL
 * */
void verifier(attestation_result_type* attestation, uint8_t* frame, uint16_t frame_dim) {
	uint8_t lenght_claims;
	uint8_t claims[MAX_PK_SIZE];
	uint8_t signature[MAX_PK_SIZE];

	extracting_frame(frame, frame_dim, claims, &lenght_claims, signature);

	attestation -> validity_signature = check_signature(lenght_claims, claims, signature);
	attestation -> validity_policy = check_apprasial_policy_verifier(claims);

	memcpy(attestation -> claims, claims, lenght_claims);

	return;
}

/*
 * @brief Extracts the claims, lenght of the claims and signature of the given frame
 * @param claims is the configuration string sent by attester
 * @param leght_claims is the first byte in the ethernet frame, is useful to dividing claims and signature
 * @param signature is used for authentication and integrity checking
 * @retVal NULL
 * */
void extracting_frame(uint8_t* frame, uint16_t frame_dim, uint8_t* claims, uint8_t* lenght_claims, uint8_t* signature) {

	/* The first byte is the lenght */
	*lenght_claims = frame[0];

	/* Copying the claims from the frame */
	memcpy(claims, &frame[1], *lenght_claims);

	uint16_t signature_dim = frame_dim - *lenght_claims;

	/* Copying the signature from the frame */
	memcpy(signature, &frame[*lenght_claims + 1], signature_dim);

	return;
}

 /*
 * @brief Receiving packets. First has to receive a control packet specifying the real dimension of the packet, sends the ACK
 * for the control packet; then waits the real packet, when received send the ACK.
 * @retVal
 * */
int receive(uint8_t evidence[MAX_PK_SIZE], uint16_t* evidence_dim, uint8_t attester_mac_address[6], uint8_t router_mac_address[6]) {

	uint8_t control_pk[CONTROL_PK_DIM];
	
	//if(HAL_UART_Receive(&hlpuart1, control_pk, sizeof(uint8_t) * 18, 5000) == HAL_OK) {
    umbra_uart_read(control_pk, 18);
	
	/* Debugging */
	//umbra_uart_write(control_pk, 18);
	
		/* Control frame received.
		 * Checking lenght of the real packet to receive
		 * */
		if(control_pk[CONTROL_PK_LENGHT] == 2) {

			/* If the lenght of the body frame is of 2 byte, it is the control packet */
			uint8_t first_byte = control_pk[CONTROL_PK_LENGHT + 1];
			uint8_t second_byte = control_pk[CONTROL_PK_LENGHT + 2];
			*evidence_dim = ((uint16_t)first_byte << 8) | second_byte;

			/* Saving attester mac */
			for(int i = 0; i < 6; i++) {
				attester_mac_address[i] = control_pk[i + 7]; // i + 7 points to the first src mac address of the received packet
			}

			/* Sending ACK */
			uint8_t ack_frame = (uint8_t) ACK_FRAME;
			uint8_t ack[ACK_PK_DIM];
			create_ethernet_pk(ack, attester_mac_address, router_mac_address,  &ack_frame, (uint8_t) ACK_FRAME_DIM);
			//HAL_UART_Transmit(&hlpuart1, (uint8_t*) &ack, ACK_PK_DIM, 5000);
            umbra_uart_write(ack, ACK_PK_DIM);

			//if(/*HAL_UART_Receive(&hlpuart1, evidence, *evidence_dim, 5000) == HAL_OK*/ 1) {
                umbra_uart_read(evidence, *evidence_dim);
				return CORRECT_COMMUNICATION;
			//}
		} else {
			return CORRUPTED_PACKET;
		}

	/*} else {
		return RECEIVE_FAILURE;
	}*/
}

/*
 * @brief Extract the frame and src mac address of the evidence
 * */
void extract_eth(uint8_t src_mac_address[6], uint8_t* evidence, uint16_t evidence_dim, uint8_t* frame, uint16_t* frame_dim) {

	/* Extracting source mac address */
	int r = 0;
	for(int i = 7; i < 13; i++) {
		src_mac_address[r] = evidence[i];
		r++;
	}

	/* Extracting frame */
	*frame_dim = evidence_dim - BASE_ETH_DIM;
	memcpy(frame, &evidence[15], *frame_dim);

}

/*
 * @brief Creates an ethernet packet with 1 byte delimiter, 6 bytes src mac, 6 bytes dst mac, ethernet type 0x0800 and body frame
 * @param eth_pk: packet to prepare
 * @param dst_mac: destination mac address
 * @param src_mac: source mac address
 * @param frame: body frame
 * @param frame_dim: body frame dimension
 * @retval NULL
 * */
void create_ethernet_pk(uint8_t* eth_pk, uint8_t *dst_mac, uint8_t *src_mac, uint8_t *frame, uint8_t frame_dim) {

	eth_pk[0] = 0x00;

	for(int i = 0; i < 6; i++) {
		eth_pk[i+1] = dst_mac[i];
		eth_pk[i+7] = src_mac[i];
	}

	eth_pk[13] = 0x08;
	eth_pk[14] = 0x00;

	memcpy(&eth_pk[15], frame, frame_dim);

}

/*
* @brief Implementation of memcpy
*/

 void *memcpy(void *dest, const void *src, size_t count) {

     unsigned char *d = (unsigned char *)dest;
     const unsigned char *s = (const unsigned char *)src;

     for(size_t i = 0; i < count; i++) {
         d[i] = s[i];
     }

     return d;
 }

