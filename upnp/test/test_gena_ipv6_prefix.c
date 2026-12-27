/* test_gena_ipv6_prefix.c
 *
 * Regression test: GENA callback URLs must match the whole IPv6 prefix.
 *
 * gena_validate_delivery_urls() compared only prefix/8 bytes of an IPv6
 * callback address. A prefix whose length is not a multiple of 8 was
 * therefore checked as the next shorter multiple of 8: with a /60 prefix,
 * a callback on a neighbouring /60 was accepted. A prefix length of 0,
 * which means the prefix was never filled in, compared no bytes at all
 * and accepted any IPv6 callback.
 *
 * The check is the CallStranger mitigation (CVE-2020-12695): a subscriber
 * chooses the callback URL, and the device later sends NOTIFY requests to
 * that address. The callback must stay on the device's own prefix.
 *
 * gena_validate_delivery_urls() is not exported from the shared library,
 * so this test links the static library.
 */

#include "sock.h"
#include "upnpapi.h"
#include "uri.h"

#include <stdio.h>
#include <string.h>

#ifndef _WIN32
	#include <arpa/inet.h>
#endif

extern int gena_validate_delivery_urls(SOCKINFO *info, URL_list *url_list);

static int failures;

static void expect_validate(const char *url, int want_ok)
{
	SOCKINFO info;
	URL_list list;
	uri_type parsed;
	int rc;
	int ok;

	memset(&info, 0, sizeof info);
	info.foreign_sockaddr.ss_family = AF_INET6;
	memset(&parsed, 0, sizeof parsed);
	if (parse_uri(url, strlen(url), &parsed) != HTTP_SUCCESS) {
		printf("FAIL: parse_uri(%s) failed\n", url);
		failures++;
		return;
	}
	memset(&list, 0, sizeof list);
	list.size = 1;
	list.parsedURLs = &parsed;

	rc = gena_validate_delivery_urls(&info, &list);
	ok = rc == 0;
	if (ok != want_ok) {
		printf("FAIL: callback %s was %s, expected %s\n",
			url,
			ok ? "accepted" : "rejected",
			want_ok ? "accepted" : "rejected");
		failures++;
		return;
	}
	printf("PASS: callback %s was %s\n", url, ok ? "accepted" : "rejected");
}

int main(void)
{
#ifdef _WIN32
	puts("SKIP: IPv6 interface globals are not filled in on Windows.");
	return 0;
#else
	/* Link-local address is required before any IPv6 callback is
	 * checked. The ULA below is the address whose prefix is tested. */
	strcpy(gIF_IPV6, "fe80::1");
	gIF_IPV6_PREFIX_LENGTH = 64;
	strcpy(gIF_IPV6_ULA_GUA, "fd12:3456:789a:bc10::1");
	gIF_IPV6_ULA_GUA_PREFIX_LENGTH = 60;

	/* Same /60: fd12:3456:789a:bc10::/60 covers bc10 through bc1f. */
	expect_validate("http://[fd12:3456:789a:bc10::2]:9/cb", 1);
	expect_validate("http://[fd12:3456:789a:bc1f::1]:9/cb", 1);
	/* bc20 differs in the last nibble of the /60 prefix. Comparing
	 * only 60/8 = 7 bytes treats the prefix as /56 and accepts it. */
	expect_validate("http://[fd12:3456:789a:bc20::1]:9/cb", 0);
	expect_validate("http://[fd12:3456:789a:bd10::1]:9/cb", 0);

	/* An unknown prefix must not accept a callback. */
	gIF_IPV6_ULA_GUA_PREFIX_LENGTH = 0;
	expect_validate("http://[fd12:3456:789a:bc10::2]:9/cb", 0);
	expect_validate("http://[2001:db8::1]:9/cb", 0);

	/* A /64 prefix is a multiple of 8 and must keep working. */
	gIF_IPV6_ULA_GUA_PREFIX_LENGTH = 64;
	expect_validate("http://[fd12:3456:789a:bc10::2]:9/cb", 1);
	expect_validate("http://[fd12:3456:789a:bc11::1]:9/cb", 0);

	if (failures != 0) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	puts("All checks passed.");
	return 0;
#endif
}
