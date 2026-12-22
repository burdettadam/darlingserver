#include "credential-transition.h"
#include <stdio.h>

int main(void) {
	const dtape_credentials_t original = {101,102,103,201,202,203};
	const struct {
		uint32_t op, first, second;
		dtape_credential_status_t status;
		dtape_credentials_t expected;
	} cases[] = {
		{dserver_credential_get,0,0,dtape_credential_success,original},
		{dserver_credential_get,1,0,dtape_credential_invalid,original},
		{dserver_credential_seteuid,103,0,dtape_credential_success,{101,103,103,201,202,203}},
		{dserver_credential_setegid,201,0,dtape_credential_success,{101,102,103,201,201,203}},
		{dserver_credential_setreuid,102,101,dtape_credential_success,{102,101,101,201,202,203}},
		{dserver_credential_setregid,202,999,dtape_credential_denied,original},
		{dserver_credential_setreuid,999,101,dtape_credential_denied,original},
		{dserver_credential_setgid,UINT32_MAX,0,dtape_credential_invalid,original},
		{UINT32_MAX,0,0,dtape_credential_invalid,original},
	};
	for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); i++) {
		dtape_credentials_t before = original, result = {0};
		if (dtape_credential_transition(&before,cases[i].op,cases[i].first,cases[i].second,&result)
			!= cases[i].status || !dtape_credentials_equal(&result,&cases[i].expected)
			|| !dtape_credentials_equal(&before,&original)) {
			fprintf(stderr,"transition case %u failed\n",i);
			return 1;
		}
	}
	dtape_credentials_t ids = original, expected = {101,102,102,201,202,202};
	record_exec_saved_ids(&ids);
	return !dtape_credentials_equal(&ids,&expected);
}
