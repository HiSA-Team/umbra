#include "remote_attestation.h"
#include "umbra_uart.h"

#define ENCLAVE_CODE __attribute__((section(".app.enclave_code")))


/* See the bodies for more details */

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
void registration_flow(OperationRequest request, uint8_t* CLIENT_MAC, uint8_t* RP_MAC, uint8_t* RP_NAME, CredentialRecord* records, uint8_t* records_count, uint8_t* user_id_counter) ENCLAVE_CODE;
int strncmp(const char *s1, const char *s2, size_t n) ENCLAVE_CODE;
void authentication_flow(OperationRequest request, uint8_t* CLIENT_MAC, uint8_t* RP_MAC, uint8_t* RP_NAME, CredentialRecord* records, uint8_t* records_count) ENCLAVE_CODE;
void send_final_ack(uint8_t ack, uint8_t* CLIENT_MAC, uint8_t* RP_MAC) ENCLAVE_CODE;
 void create_ethernet_pk(uint8_t *eth_pk,
                               uint8_t *dst_mac,
                               uint8_t *src_mac,
                               uint8_t *frame,
                               uint8_t frame_dim) ENCLAVE_CODE;

void eth_receive(uint8_t *frame, size_t max_len) ENCLAVE_CODE;
void parse_registration_request( uint8_t *frame,
                                           OperationRequest *out) ENCLAVE_CODE;
void parse_public_key_credential_registration(
         uint8_t *eth_pkt,
        AuthenticatorAttestationResponse *out) ENCLAVE_CODE;
void parse_assertion_response( uint8_t *eth_pkt,
                                     AuthenticatorAssertionResponse *out) ENCLAVE_CODE;
int verify( uint8_t *pub_key,
                        AuthenticatorDataRegistration *auth_data,
                        uint8_t *sig) ENCLAVE_CODE;
int verify_assertion( uint8_t *pub_key,
                                  uint8_t *authenticator_data,
                                  uint8_t *sig) ENCLAVE_CODE;
void store_credential_record( CredentialRecord *rec, CredentialRecord* records, uint8_t* records_count) ENCLAVE_CODE;
CredentialRecord *find_by_name( uint8_t *username, uint8_t username_len, CredentialRecord* records, uint8_t* records_count) ENCLAVE_CODE;
void next_user_id(uint8_t* user_id, uint8_t* user_id_counter) ENCLAVE_CODE;
void application_init(OperationRequest *request, uint8_t*, uint8_t*) ENCLAVE_CODE;
void credentials_get( PublicKeyCredentialRequestOptions *public_key,
                                AuthenticatorAssertionResponse *result, uint8_t* CLIENT_MAC, uint8_t* RP_MAC) ENCLAVE_CODE;
void remote_attestation(uint8_t register_auth_attester[5][6],
		uint8_t* RP_MAC,
		uint8_t evidence[PKT_MAX],
	    uint16_t *evidence_dim,
	    uint8_t frame[PKT_MAX],
	    uint16_t *frame_dim,
	    uint8_t src_mac_address[6],
	    reference_values_verifier *ref_verifier,
	    attestation_result_type *attestation,
	    uint8_t attester_mac_address[6],
	    int *count_register) ENCLAVE_CODE;
void prepare_next_operation(uint8_t*) ENCLAVE_CODE;

int relying_party() {

	uint8_t RP_NAME[RP_LEN];
	RP_NAME[0] = 'U';
	RP_NAME[1] = 'M';
	RP_NAME[2] = 'B';
	RP_NAME[3] = 'R';
	RP_NAME[4] = 'A';

    uint8_t RP_MAC[6];
	RP_MAC[0] = 0xa1;
	RP_MAC[1] = 0xa2;
	RP_MAC[2] = 0xa3;
	RP_MAC[3] = 0xa4;
	RP_MAC[4] = 0xa5;
	RP_MAC[5] = 0xa6;

    uint8_t CLIENT_MAC[6];
	CLIENT_MAC[0] = 0xf1;
	CLIENT_MAC[1] = 0xf2;
	CLIENT_MAC[2] = 0xf3;
	CLIENT_MAC[3] = 0xf4;
	CLIENT_MAC[4] = 0xf5;
	CLIENT_MAC[5] = 0xf6;

   	CredentialRecord records[MAX_USERS];
   	uint8_t          records_count = 0;
   	uint8_t         user_id_counter = 0;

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

	/* Saving attester_mac_address (temporary variable used in remote attestation) */
	uint8_t attester_mac_address[6];

	/* Object containing authorized nodes, this is just a simple implementation */
	int count_register = 0;
	uint8_t register_auth_attester[4][6];

   umbra_uart_claim();

	while (1) {

		OperationRequest request;

		/* Waits operation request from client */
		application_init(&request, CLIENT_MAC, RP_MAC);

		/* Checking operation requested from client */
		if(request.op == 0x01) {
			remote_attestation(
		    	register_auth_attester,
		    	(uint8_t *)RP_MAC,
		    	evidence,
		    	&evidence_dim,
		    	frame,
		    	&frame_dim,
		    	src_mac_address,
		    	&ref_verifier,
		    	&attestation,
		    	attester_mac_address,
		    	&count_register
			);

			registration_flow(request, CLIENT_MAC, RP_MAC, RP_NAME, records, &records_count, &user_id_counter);

		} 
		else {
			authentication_flow(request, CLIENT_MAC, RP_MAC, RP_NAME, records, &records_count);
		}
  
	}
	
	umbra_uart_release();
	return 0;
}


void authentication_flow(OperationRequest request, uint8_t* CLIENT_MAC, uint8_t* RP_MAC, uint8_t* RP_NAME, CredentialRecord* records, uint8_t* records_count) {
	CredentialRecord *record = find_by_name(request.username, request.username_len, records, records_count);

	/* Build publicKey */
	PublicKeyCredentialRequestOptions public_key;
	memcpy(public_key.rp_id, RP_NAME, RP_LEN);
	public_key.credential_id = record->credential_id;

	/* 1° operation on Web Authentication API */
	AuthenticatorAssertionResponse result;
	credentials_get(&public_key, &result, CLIENT_MAC, RP_MAC);

	/* 7.2 WebAuth specification */
	uint8_t *authenticator_data = result.authenticator_data;
	uint8_t *sig                = result.signature;

	/* 6° operation on Web Authentication API */
	int res = verify_assertion(record->pub_key, authenticator_data, sig);

	/* Final send to client */
	send_final_ack(0xaa, CLIENT_MAC, RP_MAC);
}

/* 1° operation: get(publicKey) towards the user agent, wait for its response. */
void credentials_get( PublicKeyCredentialRequestOptions *public_key,
                                AuthenticatorAssertionResponse *result, uint8_t* CLIENT_MAC, uint8_t* RP_MAC)
{
    uint8_t eth_pk[ETH_BASE_DIM + PublicKeyCredentialRequestOptionsDIM];
    create_ethernet_pk(eth_pk, (uint8_t*) CLIENT_MAC, (uint8_t*) RP_MAC,
                       (uint8_t*) public_key, PublicKeyCredentialRequestOptionsDIM);

   // HAL_UART_Transmit(&hlpuart1, eth_pk, ETH_BASE_DIM + PublicKeyCredentialRequestOptionsDIM,
    //                  HAL_MAX_DELAY);                       /* Client calls getAssertion() */
	umbra_uart_write(eth_pk, ETH_BASE_DIM + PublicKeyCredentialRequestOptionsDIM);

    uint8_t pkt[PKT_MAX];
    // HAL_UART_Receive(&hlpuart1, pkt, ETH_BASE_DIM + AuthenticatorAssertionResponseDIM,
    //                  HAL_MAX_DELAY);
	umbra_uart_read(pkt, ETH_BASE_DIM + AuthenticatorAssertionResponseDIM);

    parse_assertion_response(pkt, result);

    return;
}

/*
* @brief: FIDO2 credential storing
*/
void store_credential_record( CredentialRecord *rec, CredentialRecord* records, uint8_t* records_count)
{
    records[*records_count].credential_id = rec -> credential_id;
    records[*records_count].user_id = rec -> user_id;
    records[*records_count].user_name_len = rec -> user_name_len;
    memcpy(records[*records_count].user_name, rec -> user_name, rec -> user_name_len);
    memcpy(records[*records_count].pub_key, rec -> pub_key, PUBLIC_KEY_LEN);

    (*records_count)++;

    return;
}

/* Receive packet from client and prepare the application to the next operation (registration or authentication) */
void application_init(OperationRequest *request, uint8_t* CLIENT_MAC, uint8_t* RP_MAC) {

	uint8_t pkt[PKT_MAX];
	eth_receive(pkt, PHASE0_MAX_SIZE);
	parse_registration_request(pkt, request);

	uint8_t ack = ACK_CODE;
	uint8_t pkt_ack[ETH_BASE_DIM + 1];
	create_ethernet_pk(pkt_ack, CLIENT_MAC, RP_MAC, &ack, 1);
	//HAL_UART_Transmit(&hlpuart1, &ack, ETH_BASE_DIM + 1, HAL_MAX_DELAY);
	umbra_uart_write(&ack, ETH_BASE_DIM + 1);
}


/*
* @brief: Extracting the ethernet packet and building the object according to the specification 
*/
void parse_public_key_credential_registration( uint8_t *eth_pkt, AuthenticatorAttestationResponse *out)
{
	/* The [0-14] indexs of eth_pkt is about ethernet packet information. [15] contains the credential id. [16 - 85] contains the attestation object*/
		/* About AttestationObject the first bytes are about authenticatorData and the rest about attestationStatement*/
			/* The first five bytes of authenticatorData are the rpId (UMBRA) */
				/* The remain is about attestedCredential data, where the first byte is credentialId and the 32 next bytes the publicKey */
		/* The next bytes of AttestationObject is the attestationStatement containing the signature of 32 bytes*/

	memcpy(out -> attestation_object.auth_data.rp_id, &eth_pkt[15], RP_LEN);
	out -> attestation_object.auth_data.attested_credential_data.credential_id = eth_pkt[15 + RP_LEN];
	memcpy(out ->  attestation_object.auth_data.attested_credential_data.credential_public_key, &eth_pkt[15 + RP_LEN + 1], PUBLIC_KEY_LEN);
	memcpy(out -> attestation_object.att_stmt.sig, &eth_pkt[15 + RP_LEN + 1 + PUBLIC_KEY_LEN], SIG_LEN);

    return;
}

/*
* @brief Registration according to the FIDO2 - WebAuth - specification
*/
void registration_flow(OperationRequest request, uint8_t* CLIENT_MAC, uint8_t* RP_MAC, uint8_t* RP_NAME, CredentialRecord* records, uint8_t* records_count, uint8_t* user_id_counter)
{
    uint8_t pkt[PKT_MAX];

    /* Build publicKey */
    PublicKeyCredentialCreationOptions public_key;
    memcpy(public_key.rp, RP_NAME, RP_LEN);
    next_user_id(&public_key.user_id, user_id_counter);
    memcpy(public_key.username, request.username, request.username_len);
    public_key.username_len = request.username_len;

    /* 1° operation on Web Authentication API */
    AuthenticatorAttestationResponse result;
    
    uint8_t eth_pk[ETH_BASE_DIM + PublicKeyCredentialCreationOptionsDIM];
    create_ethernet_pk(eth_pk, CLIENT_MAC, RP_MAC, (uint8_t*) &public_key, ETH_BASE_DIM + PublicKeyCredentialCreationOptionsDIM);
    //HAL_UART_Transmit(&hlpuart1, eth_pk, ETH_BASE_DIM + PublicKeyCredentialCreationOptionsDIM, HAL_MAX_DELAY); /* Client calls createNewCredential() */
	umbra_uart_write(eth_pk, ETH_BASE_DIM + PublicKeyCredentialCreationOptionsDIM);

    //HAL_UART_Receive(&hlpuart1, pkt, ETH_BASE_DIM + AuthenticatorAttestationResponseDIM, HAL_MAX_DELAY);
	umbra_uart_read(pkt, ETH_BASE_DIM + AuthenticatorAttestationResponseDIM);

    parse_public_key_credential_registration(pkt, &result);

    /* 6° operation on Web Authentication API */

    /* Attestation statement verification (self-attestation) */
     AuthenticatorDataRegistration *auth_data = &result.attestation_object.auth_data;
     uint8_t *sig     = result.attestation_object.att_stmt.sig;
     uint8_t *pub_key = auth_data->attested_credential_data.credential_public_key;

    /* Validation */

    /* Fake function*/
    uint8_t res_validation = verify(pub_key, auth_data, sig);

    /* Final credential storing */
    CredentialRecord record;
    memcpy(record.user_name, public_key.username, public_key.username_len);
    record.user_name_len = public_key.username_len;
    record.user_id = public_key.user_id;
    record.credential_id = auth_data->attested_credential_data.credential_id;
    memcpy(record.pub_key, pub_key, PUBLIC_KEY_LEN);

    store_credential_record(&record, records, records_count);

    /* Final send to client */
    uint8_t final_ack = 0xAA;
    create_ethernet_pk(pkt, CLIENT_MAC, RP_MAC, &final_ack, 1);
    //HAL_UART_Transmit(&hlpuart1, (uint8_t*) &pkt, ETH_BASE_SIZE + 1, HAL_MAX_DELAY);
	umbra_uart_write(pkt, ETH_BASE_SIZE + 1);
}


void send_final_ack(uint8_t ack, uint8_t* CLIENT_MAC, uint8_t* RP_MAC)
{
    uint8_t pkt[ETH_BASE_SIZE + 1];

    create_ethernet_pk(pkt, (uint8_t*) CLIENT_MAC, (uint8_t*) RP_MAC, &ack, 1);
    //HAL_UART_Transmit(&hlpuart1, pkt, ETH_BASE_SIZE + 1, HAL_MAX_DELAY);
	umbra_uart_write(pkt, ETH_BASE_SIZE + 1);
}

/*
* @brief: Finding the name in authentication flow
*/
CredentialRecord *find_by_name( uint8_t *username, uint8_t username_len, CredentialRecord* records, uint8_t* records_count)
{
    for(int i = 0; i < *records_count; i++) {
    	if(records[i].user_name_len == username_len) {
    		if(strncmp(records[i].user_name, username, username_len) == 0) {
    			return &records[i];
    		}
    	}
    }
}

/*
@brief Remote attestation high level logic.
*/
void remote_attestation(uint8_t register_auth_attester[5][6],
		uint8_t* RP_MAC,
		uint8_t evidence[PKT_MAX],
	    uint16_t *evidence_dim,
	    uint8_t frame[PKT_MAX],
	    uint16_t *frame_dim,
	    uint8_t src_mac_address[6],
	    reference_values_verifier *ref_verifier,
	    attestation_result_type *attestation,
	    uint8_t attester_mac_address[6],
	    int *count_register) {

	if(receive(evidence, evidence_dim, attester_mac_address, RP_MAC) == CORRECT_COMMUNICATION) {
			extract_eth(src_mac_address, evidence, *evidence_dim, frame, frame_dim);

			// if lenght(frame) == 1 -> is a dhcp service request, so a registration checking has to be done
			if(sizeof(uint8_t) * (*frame_dim) == 1) {
				checking_registration();
			} else {

				/* Starts Verifier */
				verifier(attestation, frame, *frame_dim);

				/* Return control to Relying Party */
				uint8_t pk[23];
				if(attestation -> validity_signature == VALID_SIGNATURE) {
					if(check_apprasial_policy_relying_party(*attestation) == VALID_POLICY_RELYING_PARTY) {

						save_attester(register_auth_attester, src_mac_address, count_register);

						/* Sends correct remote attestation to attester */
						int to_send = ATTESTER_REGISTERED;
						create_ethernet_pk(pk, src_mac_address, RP_MAC, (uint8_t*) &to_send, sizeof(int));
						//HAL_UART_Transmit(&hlpuart1, pk, 19, HAL_MAX_DELAY);
						umbra_uart_write(pk, 19);
					} else {
						int to_send = INVALID_POLCY_VERIFIER;
						create_ethernet_pk(pk, src_mac_address, RP_MAC, (uint8_t*) &to_send, sizeof(int));
						//HAL_UART_Transmit(&hlpuart1, pk, 19, HAL_MAX_DELAY);
						umbra_uart_write(pk, 19);
					}
				} else {
					int to_send = INVALID_SIGNATURE;
					create_ethernet_pk(pk, src_mac_address, RP_MAC, (uint8_t*) &to_send, sizeof(int));
					//HAL_UART_Transmit(&hlpuart1, pk, 19, HAL_MAX_DELAY);
					umbra_uart_write(pk, 19);
				}
			}
		}
}

/* Fake crypto, must match the Client sign(). */
int verify_assertion( uint8_t *pub_key,
                                  uint8_t *authenticator_data,
                                  uint8_t *sig)
{
    /* TODO */
    return 0;
}

/* Fake crypto, must match the Client sign(). */
 int verify( uint8_t *pub_key,
                        AuthenticatorDataRegistration *auth_data,
                        uint8_t *sig)
{
    /* TODO */
    return 0;
}

/*
@brief: Extracting assertion in authentication flow
*/
 void parse_assertion_response( uint8_t *eth_pkt,
                                     AuthenticatorAssertionResponse *out)
{
    /* [0-14] ethernet info. [15-19] authenticator_data (rpId). [20-51] signature. */
    memcpy(out -> authenticator_data, &eth_pkt[15], RP_LEN);
    memcpy(out -> signature, &eth_pkt[20], SIG_LEN);
}

/*
 * @brief Saves the mac_address of valid attesters
 * */

 void save_attester(uint8_t register_auth_attester[][6], uint8_t* src_mac_address, int* count_register) {
	/* Comparing with already registered nodes */
	memcpy(register_auth_attester[*count_register], src_mac_address, 6);
	(*count_register)++;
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

 void eth_receive(uint8_t *frame, size_t max_len)
{
    //HAL_UART_Receive(&hlpuart1, frame, max_len, HAL_MAX_DELAY);
	umbra_uart_read(frame, max_len);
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
 * @brief Checks signature, evaluating authentication and integrity of the received packet
 * @retVal 1 if valid
 * @retVal 0 if not valid
 * */
 uint8_t check_signature(uint8_t lenght_claims, uint8_t* claims, uint8_t* signature) {
	//Todo
	return 1;
}

 void parse_registration_request( uint8_t *frame,
                                           OperationRequest *out)
{
	uint8_t length = frame[15];
	uint8_t operation = frame[16];
	memcpy(out -> username, &frame[17], length);
	out -> username_len = length;
	out -> op = operation;

    return;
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
 * */
 int receive(uint8_t evidence[MAX_PK_SIZE], uint16_t* evidence_dim, uint8_t attester_mac_address[6], uint8_t router_mac_address[6]) {

	uint8_t control_pk[CONTROL_PK_DIM];

	//if(HAL_UART_Receive(&hlpuart1, control_pk, sizeof(uint8_t) * 18, HAL_MAX_DELAY) == HAL_OK) {
		umbra_uart_read(control_pk, sizeof(uint8_t) * 18);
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
			//HAL_UART_Transmit(&hlpuart1, (uint8_t*) &ack, ACK_PK_DIM, HAL_MAX_DELAY);
			umbra_uart_write(ack, ACK_PK_DIM);

			//if(HAL_UART_Receive(&hlpuart1, evidence, *evidence_dim, HAL_MAX_DELAY) == HAL_OK) {
			umbra_uart_read(evidence, *evidence_dim);
				
				//HAL_UART_Transmit(&hlpuart1, (uint8_t*) &ack, ACK_PK_DIM, 5000);
				return CORRECT_COMMUNICATION;
			//}
		} else {
			return CORRUPTED_PACKET;
		}

	// } else {
	// 	return RECEIVE_FAILURE;
	// }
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
* @brief: Each user has its own id
*/
 void next_user_id(uint8_t* user_id, uint8_t* user_id_counter)
{
	*(user_id) = (*user_id_counter)++;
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

 int strncmp(const char *s1, const char *s2, size_t n)
{
    size_t i;

    i = 0;
    while (i < n && s1[i] == s2[i] && s1[i] != '\0')
        i++;
    if (i == n)
        return (0);
    return ((unsigned char)s1[i] - (unsigned char)s2[i]);
}


