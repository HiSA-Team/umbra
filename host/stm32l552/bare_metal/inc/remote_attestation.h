#include <stdint.h>
#include <stddef.h>

/* Definition of failures for Remote Attestation */
#define CORRUPTED_PACKET -1
#define TRASMITION_FAILURE -2
#define RECEIVE_FAILURE -3
#define INVALID_SIGNATURE -4
#define INVALID_POLCY_VERIFIER -5
#define INVALID_POLICY_RELYING_PARTY -6

/* Control definition for Remote Attestation */
#define CORRECT_COMMUNICATION 0
#define VALID_SIGNATURE 1
#define VALID_POLICY_VERIFIER 2
#define VALID_POLICY_RELYING_PARTY 3
#define ATTESTER_REGISTERED 4
#define CONTROL_PK_DIM 18
#define CONTROL_PK_LENGHT 15
#define EVIDENCE_DIM 320
#define ACK_FRAME 0xff //255
#define ACK_FRAME_DIM 1
#define BASE_ETH_DIM 15
#define MAX_PK_SIZE 350
#define MAX_FRAME_SIZE 350
#define ACK_PK_DIM BASE_ETH_DIM + ACK_FRAME_DIM

/* Definition for FIDO2*/
#define ACK_CODE 0xaa

#define RP_LEN                 5      /* "UMBRA" */
#define USERNAME_MAX           32     /* ASCII, length given by the frame length */
#define PUBLIC_KEY_LEN         32     /* placeholder */
#define SIG_LEN                32     /* placeholder */
#define ETH_BASE_DIM		   15

#define REGISTRATION_REQUEST 0xbb
#define AUTHENTICATION_REQUEST 0xcc

#define PublicKeyCredentialRequestOptionsDIM 6    /* rp_id (5) + credential_id (1) */
#define AuthenticatorAssertionResponseDIM    37   /* authenticator_data (5) + signature (32) */

#define PublicKeyCredentialCreationOptionsDIM 39
#define AuthenticatorAttestationResponseDIM 70

#define PKT_MAX        1500
#define MAX_USERS        8
#define ETH_BASE_SIZE	 15
#define PHASE0_MAX_SIZE  ETH_BASE_SIZE + 2 + 32 /* 15 + 1 (username length) + 1 (operation) + 32 (username ASCII) */

/* The sequent objects has similar names to the specifications definition, see the specification for more details */

/* Type for verifier's reference values */
typedef struct reference_values_verifier {

	/* Accepted OS */
	char os[5];

	/* Future considerations */

} reference_values_verifier;

/* Type for attestation result (see the remote attestation specification) */
typedef struct attestation_result_type {
	int validity_signature;
	int validity_policy;
	uint8_t claims[MAX_PK_SIZE];
} attestation_result_type;

/* Type for ethernet packet */
typedef struct eth_type {
	uint8_t delimator; /* Is always empty */
	uint8_t dst_mac[6];
	uint8_t src_mac[6];
	uint8_t ether_type[2];
	uint8_t* frame;
} eth_type;


/* PublicKey - Login (RP -> CLIENT) */
typedef struct {
    uint8_t rp_id[RP_LEN];
    uint8_t credential_id;
} PublicKeyCredentialRequestOptions;

/* AuthenticatorAssertionResponse - Login (CLIENT -> RP) */
typedef struct {
    uint8_t authenticator_data[RP_LEN];
    uint8_t signature[SIG_LEN];
} AuthenticatorAssertionResponse;

/* Useful for operation definition by the client ("Registration or authentication?") */
typedef struct {
    uint8_t username[USERNAME_MAX];
    uint8_t username_len;
    uint8_t op;
} OperationRequest;

/* PublicKey - Registration (RP -> CLIENT) */
typedef struct {
    uint8_t rp[RP_LEN];
    uint8_t user_id;
    uint8_t username_len;
    uint8_t username[USERNAME_MAX];
} PublicKeyCredentialCreationOptions;

/* AttestedCredentialData - Registration */
typedef struct {
    uint8_t credential_id;
    uint8_t credential_public_key[PUBLIC_KEY_LEN];
} AttestedCredentialData;

/* AuthenticatorData - Registration */
typedef struct {
    uint8_t rp_id[RP_LEN];
    AttestedCredentialData attested_credential_data;
} AuthenticatorDataRegistration;

/* AttestationStatement */
typedef struct {
    uint8_t sig[SIG_LEN];
} AttestationStatement;

/* AttestationObject - Registration */
typedef struct {
    AuthenticatorDataRegistration auth_data;
    AttestationStatement          att_stmt;
} AttestationObject;

/* AuthenticatorAttestationResponse - Registration */
typedef struct {
    AttestationObject attestation_object;
} AuthenticatorAttestationResponse;

/* CredentialRecord - RP-side storage */
typedef struct {
    uint8_t user_name[USERNAME_MAX];
    uint8_t user_name_len;
    uint8_t user_id;
    uint8_t credential_id;
    uint8_t pub_key[PUBLIC_KEY_LEN];
} CredentialRecord;