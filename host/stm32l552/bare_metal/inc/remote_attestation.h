#include <stdint.h>
#include <stddef.h>
/* Definition of failures */
#define CORRUPTED_PACKET -1
#define TRASMITION_FAILURE -2
#define RECEIVE_FAILURE -3
#define INVALID_SIGNATURE -4
#define INVALID_POLCY_VERIFIER -5
#define INVALID_POLICY_RELYING_PARTY -6

/* Control definition */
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

/* Type for verifier's reference values */
typedef struct reference_values_verifier {

	/* Accepted OS */
	char os[5];

	/* Future considerations */

} reference_values_verifier;

/* Type for attestation result */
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