/**
 * @file
 *
 * Sets a server up to fetch the revocation evidence its clients' certificates
 * name: the part that is this library's. Listening is `net`'s.
 */

#include <ghoti.io/certificate-fetch/certificate-fetch.h>

#include <ghoti.io/net/net.h>

#include <stdio.h>

/* Has client certificates that name a CRL or an OCSP responder checked against
 * what is there. `tls` is the server's TLS configuration, and `settings` the
 * settings its listener will be given. */
static GCFETCH_Result fetch_evidence(GNIO_Server * server, GTLS_ContextConfig * tls,
    GNIO_TlsSettings * settings, GCFETCH_Fetcher ** fetcher) {
  GCFETCH_Config config;
  gcfetch_config_default(&config);
  config.budget = gnio_server_budget(server);
  GCFETCH_Result result = gcfetch_create(&config, fetcher);
  if (result == GCFETCH_OK) {
    tls->revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    settings->fetcher = gcfetch_tls_fetcher(*fetcher);
  }
  return result;
}

int main(void) {
  GNIO_Server * server = NULL;
  if (gnio_server_create(NULL, &server) != GNIO_OK) {
    return 1;
  }
  GTLS_ContextConfig tls;
  GNIO_TlsSettings settings;
  gtls_context_config_default(&tls);
  gnio_tls_settings_default(&settings);
  settings.config = &tls;
  GCFETCH_Fetcher * fetcher = NULL;
  const GCFETCH_Result result =
      fetch_evidence(server, &tls, &settings, &fetcher);
  printf("%s\n", gcfetch_result_string(result));
  // Add identities, `client_auth` and a trust store to the two, make an endpoint
  // of them, and listen. Afterwards, with the connections gone:
  const int clean = gcfetch_destroy(fetcher, NULL) == GCFETCH_OK &&
      gnio_server_destroy(server, NULL) == GNIO_OK;
  return result == GCFETCH_OK && clean ? 0 : 1;
}
