# Release Notes

## `9.x`
For Spring Boot 4

### `9.8.0`
Spring Boot 4.2 ([#358](https://github.com/ch4mpy/spring-addons/pull/358), [#359](https://github.com/ch4mpy/spring-addons/pull/359)):
- The libraries are built against Spring Boot `4.2.0` (Spring Framework `7.1.0`, Spring Security `7.2.0`): use them with Boot `4.2.x`, and `9.7.1` with Boot `4.1.x`. The samples use Spring Cloud `2026.0.0`, the release train for Boot 4.2.

#### `spring-addons-starter-openapi`
- Built against `springdoc-openapi` `3.2.1`, its line for Boot 4.2, which runs on swagger-core 3 and Jackson 3.
- Breaking change: the constructors of `SpringServletEnumModelConverter` and `SpringReactiveEnumModelConverter` take a Jackson 3 `tools.jackson.databind.ObjectMapper` (springdoc's `ObjectMapperProvider.jsonMapper()`) instead of a Jackson 2 `com.fasterxml.jackson.databind.ObjectMapper`. Only an application building these converters itself is concerned: the auto-configuration passes springdoc's mapper.

#### `spring-addons-starter-rest`
- The Jetty HTTP/2 client dependencies (optional) follow the Jetty version managed by Spring Boot instead of a version pinned by the starter.

### `9.7.1`
Spring AOT (`spring-boot:process-aot`, native images) with REST clients ([#341](https://github.com/ch4mpy/spring-addons/issues/341)):

#### `spring-addons-starter-rest`
- The bean definitions of the clients declared under `com.c4-soft.springaddons.rest.client` no longer embed the resolved `SystemProxyProperties` and `SpringAddonsRestProperties`, which Spring AOT can't write as code (`Code generation does not support com.c4_soft.springaddons.rest.SystemProxyProperties`). The client factory beans bind them from the environment when they create their client, as the post-processors did when they registered the definitions: same properties, same values, and in an AOT-processed application, the values of the runtime environment.
- The three bean definition registry post-processors (`RestClient`, servlet and reactive `WebClient`) implement `BeanFactoryInitializationAotProcessor`, which keeps them out of the AOT generated code: in an AOT-processed application, they no longer run at startup, where they registered the clients a second time over the generated definitions (`BeanDefinitionOverrideException`).
- With Spring AOT, as for any bean definition, the clients, their type (`RestClient` or `WebClient`), whether they expose a builder and whether they use OAuth2 are those of the environment at build time (`process-aot` profiles and properties); their configuration (base URL, proxy, headers, ...) comes from the runtime environment.

HTTP service groups with a second properties bean ([#344](https://github.com/ch4mpy/spring-addons/issues/344)):

#### `spring-addons-starter-rest`
- The HTTP service group configurers bind `SpringAddonsRestProperties` and `SystemProxyProperties` from the environment, as the clients do since [#341](https://github.com/ch4mpy/spring-addons/issues/341), instead of injecting the beans: an application declaring a second bean of either type no longer fails to start with `NoUniqueBeanDefinitionException`. The groups no longer read these beans: their configuration comes from the `com.c4-soft.springaddons.rest` properties and from the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables (or their lower-case versions).

#### `spring-addons-starter-recaptcha`
- The auto-configured `C4ReCaptchaValidationService` no longer fails to start with a second `SystemProxyProperties` bean, or a second `RestClient.Builder` bean: a single `spring-addons-starter-rest` client declared with `expose-builder` was enough, next to Spring Boot's builder. It binds `SystemProxyProperties` from the environment instead of reading the bean (the per-service proxy is still set with `com.c4-soft.springaddons.recaptcha.http.proxy.*`), and uses the application's `RestClient.Builder` when it is unique or primary, a default builder otherwise.

Native images with reCAPTCHA ([#345](https://github.com/ch4mpy/spring-addons/issues/345)):

#### `spring-addons-starter-recaptcha`
- The auto-configuration registers the reflection hints Jackson needs to bind the `siteverify` responses (`V2ValidationResponseDto`, `V3ValidationResponseDto`) in a GraalVM native image.

JsonPath functions in native images ([#346](https://github.com/ch4mpy/spring-addons/issues/346)):

#### `spring-addons-oauth2`
- A `RuntimeHintsRegistrar` (found by Spring AOT through `META-INF/spring/aot.factories`) registers the constructors of the JsonPath functions, which JsonPath creates by reflection: a claim path using `keys()`, `first()`, `concat()`, ... (in `ClaimSet.getByJsonPath`, or an `authorities[].path`) failed in a native image with `Function of name: keys cannot be created`.

Method security expressions in native images ([#347](https://github.com/ch4mpy/spring-addons/issues/347)):

#### `spring-addons-oauth2`
- A `RuntimeHintsRegistrar` registers the public methods of `SpringAddonsMethodSecurityExpressionRoot`, which SpEL calls by reflection: with `SpringAddonsMethodSecurityExpressionHandler`, an expression using `this`, `returnObject` (`@PostAuthorize`) or `filterObject` failed in a native image (`Property or field 'returnObject' cannot be found`). The methods an application adds in its own expression root need hints from the application: `@RegisterReflection(classes = MyExpressionRoot.class, memberCategories = MemberCategory.INVOKE_PUBLIC_METHODS)`, as the handler's Javadoc shows.

Documentation and build ([#349](https://github.com/ch4mpy/spring-addons/issues/349), [#350](https://github.com/ch4mpy/spring-addons/issues/350)):
- A [Spring AOT and native images](https://ch4mpy.github.io/spring-addons/aot/) page: what `process-aot` decides at build time, the runtime hints the libraries contribute and those an application adds, Spring Cloud's refresh scope.
- The CI processes the samples ahead of time and runs their tests on the generated contexts (the `aot` profile of the samples).

### `9.7.0`
A minor version: a token refresh now updates the user identity in the session of servlet OAuth2 clients, and maps the authorities of reactive ones as the login does, which changes their behavior ([#332](https://github.com/ch4mpy/spring-addons/issues/332), [#333](https://github.com/ch4mpy/spring-addons/issues/333), see below).

A resource server can accept only the access tokens issued to the clients it lists ([#329](https://github.com/ch4mpy/spring-addons/issues/329)):

#### `spring-addons-starter-oidc`
- New `com.c4-soft.springaddons.oidc.ops[].authorized-parties` property, empty by default (no check): the client IDs the access tokens must have been issued to. When it is set, a JWT is accepted only if its `azp` claim is listed or, when it has no `azp` (missing, null or blank), if its `client_id` claim (RFC 9068) is listed. A token with an `azp` which is not listed is refused, whatever its `client_id`. Values are compared exactly. A refused token gets a `401` with `WWW-Authenticate: Bearer error="invalid_token"` and a fixed error description, which does not echo the claim value. With Keycloak, this closes the gap left by the *audience resolve* mapper of the default `roles` scope, which puts the API in `aud` for any client of the realm with the default settings, as soon as the user holds an API role. See [the manual](https://ch4mpy.github.io/spring-addons/oidc/resource-server/#audience-and-authorized-parties-azp).
- The check is made by the auto-configured authentication manager resolvers on the tokens decoded by any `SpringAddons(Reactive)JwtDecoderFactory`, custom ones included: the contract of the factories does not change. A `(Reactive)AuthenticationManagerResolver` bean of your own skips it, unless it delegates to `SpringAddons(Reactive)JwtAuthenticationManagerResolver`. It applies to JWT decoders only, not to token introspection. New `SpringAddonsJwtValidators.authorizedPartyValidator` and `SpringAddonsJwtValidators.requireValid`, for decoders built outside these resolvers.
- When the default JWT authentication manager resolver is defined, a warning is logged at startup for each `ops[]` entry with an `iss` or a `jwk-set-uri` but no `aud`: the access tokens of that issuer are accepted whatever their audience (RFC 9068, section 4). It is logged by the new `SpringAddonsJwtValidators.warnAboutOpsWithoutAudience`, under the `com.c4_soft.springaddons.security.oidc.starter.SpringAddonsJwtValidators` logger.

Servlet OAuth2 client: a token refresh updates the `OidcUser` and authorities in the session ([#332](https://github.com/ch4mpy/spring-addons/issues/332)):

#### `spring-addons-starter-oidc`
- `PerRegistrationOAuth2AuthorizedClientProvider` is now `ApplicationEventPublisherAware`, and the `refresh_token` providers it builds publish an `OAuth2AuthorizedClientRefreshedEvent` after each refresh. They never did, so with `oauth2Login` the session kept the `OidcUser` and authorities of the login until the next one: a role granted or revoked in the meantime was in the refreshed tokens, not in the session (nor in a `/me` endpoint reading it). Spring Security's listeners now validate the refreshed ID token (OpenID Connect Core 12.2), load the user with the `OidcUserService`, map the authorities with the `GrantedAuthoritiesMapper` and save the new `OAuth2AuthenticationToken` in the session, as with Spring Security's default authorized client manager. The application context sets the publisher on the auto-configured provider and on a `PerRegistrationOAuth2AuthorizedClientProvider` bean of your own. Call `setApplicationEventPublisher` on one built outside a bean. See [the manual](https://ch4mpy.github.io/spring-addons/oidc/client/#user-identity-after-a-token-refresh).
- Behavior change: when the registration has a `user-info-uri`, the `OidcUserService` now calls the user info endpoint at each refresh.
- When the refreshed identity is refused (an ID token which does not match the login one, which can't be decoded, a failing user info request, or an `OidcUserService` of the application refusing the user), the `AuthenticationException` is rethrown as a `ClientAuthorizationException` with the `invalid_grant` error (the original error in the description, the original exception suppressed) and no `AuthenticationException` in its cause chain. The request is handled as a refused refresh: the authorization failure handler removes the authorized client and, with `client-authorization-required.enabled=true`, the session is logged out and the request answered with `401`, instead of Spring Security's authentication entry point answering while the session stays logged in. With the default `false`, the request fails with a `500` (where the refresh used to succeed, the identity being left unchecked), the session keeps the identity of the login, and the next request needing the authorized client is redirected to the authorization endpoint.
- Reactive applications: see the next entry.

Reactive OAuth2 client: a token refresh maps the authorities of the refreshed `OidcUser` as the login does ([#333](https://github.com/ch4mpy/spring-addons/issues/333)):

#### `spring-addons-starter-oidc`
- Since Spring Security 7.1, `RefreshTokenReactiveOAuth2AuthorizedClientProvider` replaces the `OidcUser` in the session after each refresh with its default `RefreshOidcUserReactiveOAuth2AuthorizationSuccessHandler`, whose authorities mapper is the identity. With `oauth2Login`, the authorities mapped at login (from `com.c4-soft.springaddons.oidc.ops[].authorities`) were then replaced by `OIDC_USER` and `SCOPE_*` at the first refresh, until the next login. The provider auto-configured by this starter now sets that handler with the beans `oauth2Login` uses at login: the `GrantedAuthoritiesMapper`, the `ReactiveOAuth2UserService<OidcUserRequest, OidcUser>` (or a default one delegating to the `ReactiveOAuth2UserService<OAuth2UserRequest, OAuth2User>`) and the `ReactiveJwtDecoderFactory<ClientRegistration>`, resolved at the first refresh.
- Behavior change: the application's `ReactiveOAuth2UserService` beans, which ran at login only, now run at each refresh whose response holds an ID token: the OpenID one, or else the OAuth2 one when the registration has a `user-info-uri`. An `AuthenticationException` they signal is handled as a refused refresh (see below).
- New `PerRegistrationReactiveOAuth2AuthorizedClientProvider#setRefreshTokenSuccessHandler`. A provider bean of your own keeps Spring Security's defaults unless you call it. See [the manual](https://ch4mpy.github.io/spring-addons/oidc/client/#user-identity-after-a-token-refresh).
- When the refreshed identity is refused (an ID token which does not match the login one, which can't be decoded, a failing user info request, or a `ReactiveOAuth2UserService` of the application refusing the user), the `AuthenticationException` is mapped to a `ClientAuthorizationException` with the `invalid_grant` error (the original error in the description, the original exception suppressed). As for servlet applications: the authorized client is removed and, with `client-authorization-required.enabled=true`, the session is logged out and the request answered with `401`, instead of the authentication entry point answering while the session stays logged in.

Concurrent first requests for a registration of a repository which is not `Iterable` ([#334](https://github.com/ch4mpy/spring-addons/issues/334)):

#### `spring-addons-starter-oidc`
- `PerRegistration(Reactive)OAuth2AuthorizedClientProvider` build the providers of such a registration (a JDBC-backed or dynamic `ClientRegistrationRepository`, for instance) once, at its first request. Concurrent first requests could corrupt the map of custom providers (`ConcurrentModificationException`) or each build their own provider chain, with its own single token flows: concurrent `refresh_token` or `client_credentials` requests were then not de-duplicated. The built providers are no longer written back into the custom providers map, and custom providers are now used whatever the grant type of the registration. The registrations of an `Iterable` repository (`InMemory(Reactive)ClientRegistrationRepository`, Spring Boot's default) are built at startup and were not affected.

### `9.6.0`
A minor version: the contract of `SpringAddonsJwtDecoderFactory` and `SpringAddonsReactiveJwtDecoderFactory` changes ([#318](https://github.com/ch4mpy/spring-addons/issues/318), see below).

A resource server answers `401` instead of `500` to a bearer token without the username claim nor `sub` ([#319](https://github.com/ch4mpy/spring-addons/issues/319)), and accepts RFC 9068 access tokens ([#318](https://github.com/ch4mpy/spring-addons/issues/318)):

#### `spring-addons-starter-oidc`
- The four default authentication converters (`jwtAuthenticationConverter` and `introspectionAuthenticationConverter`, servlet and reactive) refuse a token with neither the configured `username-claim` nor `sub` with an `InvalidBearerTokenException`: `401` with `WWW-Authenticate: Bearer error="invalid_token"` through the configured entry point, no `ERROR` log line. The `PathNotFoundException` of `OpenidClaimSet.getName()` used to escape the bearer token filter as a `500`, on `permit-all` paths too (Keycloak lightweight access tokens, the default for `admin-cli`, have no `sub`). Such a token is still refused: `sub` is required in a JWT access token (RFC 9068, section 2.2, [#301](https://github.com/ch4mpy/spring-addons/issues/301)).
- The reactive converters return the error as a signal of the `Mono` they build (this holds for `NotAConfiguredOpenidProviderException` too), instead of throwing from `convert()`.
- A name claim present with a `null` value is refused the same way. The `error_description` is a fixed text (the configured `username-claim` JSON path is not echoed to the client).
- The auto-configured JWT decoders now accept [RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068) access tokens (`typ: at+jwt`), which Spring Security's default validators reject: such tokens were answered with a `401` unless the application defined its own decoder factory. Plain JWTs (`typ: JWT`, or no `typ` header) are accepted as before.
- New `com.c4-soft.springaddons.oidc.ops[].typ` property: the accepted values for the `typ` JOSE header, compared case-insensitively, `jwt,at+jwt` by default. `typ: at+jwt` accepts only tokens typed `at+jwt` (the header only, not the claims RFC 9068 requires). A value and the same value with an `application/` prefix are the same media type (RFC 7515): `at+jwt` also accepts `application/at+jwt`. A token without a `typ` header is accepted only when the list contains `JWT` (or `application/jwt`) and an empty list restores the default. A blank `typ` header counts as a missing one.
- **Breaking**: `SpringAddonsJwtDecoderFactory` and `SpringAddonsReactiveJwtDecoderFactory` lose their three-argument `create`. Their only method is now `create(jwkSetUri, issuer, audience, typ)`, which the auto-configured authentication manager resolvers call with the accepted `typ` values:
  - A factory written as a lambda `(jwkSetUri, issuer, audience) -> ...` becomes `(jwkSetUri, issuer, audience, typ) -> ...`. A lambda or an implementation compiled against an earlier version fails with an `AbstractMethodError` when the first token is decoded. A factory which ignores `typ` makes the property ineffective for its tokens: the Javadoc of both interfaces shows the migration of such a lambda, and a `typ` aware Nimbus decoder.
  - Code calling `create` on the interfaces passes the `typ` values: `List.of("jwt")` keeps the behavior of earlier versions, `OpenidProviderProperties.DEFAULT_TYP` is the new default (`at+jwt` accepted too), and `SpringAddonsJwtValidators.effectiveTyp(opProperties.getTyp())` follows the configuration. Such code compiled against an earlier version fails with a `NoSuchMethodError`.
  - `DefaultSpringAddons(Reactive)JwtDecoderFactory` keep a three-argument `create`, deprecated and now `final`, which applies `OpenidProviderProperties.DEFAULT_TYP` (so it accepts `at+jwt` tokens, unlike before): code calling it on these classes keeps compiling and linking, and a subclass overriding it fails to compile, or to load when compiled against an earlier version, instead of being silently skipped by the resolvers. Override the four-argument `create`, which returns the `Nimbus(Reactive)JwtDecoder`.
- New `SpringAddonsJwtValidators`, the validators set by the default decoder factories: Spring Security defaults, `typ`, and issuer and audience when configured. Reusable from a custom factory, with extra validators (claims RFC 9068 requires, for instance): the `create` method of the default factories returns a `Nimbus(Reactive)JwtDecoder` on which an override can set them.

OAuth2 client (BFF): answer `401` and log the session out when the client must be authorized again, refuse an invalid post-login URI with `400` ([#320](https://github.com/ch4mpy/spring-addons/issues/320)):

#### `spring-addons-starter-oidc`
- New `com.c4-soft.springaddons.oidc.client.client-authorization-required.enabled` property, `false` by default. When `true`, a `ClientAuthorizationException` thrown while a request is processed (a `ClientAuthorizationRequiredException` when there is no authorized client for the registration, a plain `ClientAuthorizationException` when the authorization server refuses the refresh: what Spring Cloud Gateway's `TokenRelay=` filter or a `RestClient` with an authorized client manager throw), for an `authorization_code` registration, logs the session out (session invalidated, security context cleared) and is answered with `401`, without `Location` and without resolving an authorization request. Exceptions for registrations with another grant type (`client_credentials` for instance) are left untouched, and so are exceptions thrown once the response is committed. When the user is logged in with `oauth2Login` and the exception is for another `authorization_code` registration, the session is kept and the authorization of that registration is initiated (incremental authorization). With `false`, Spring Security's behavior is kept: a redirection to the authorization endpoint for the first (with the session and its `OAuth2AuthenticationToken` kept, so a `/me` endpoint keeps answering the user while every relayed call fails), a `500` for the second. A BFF serving a single page or mobile application should set it to `true` (the `bff` sample does): the frontend decides when to initiate a new login. Implemented by `ClientAuthorizationException(Web)Filter`, inserted after the `OAuth2AuthorizationRequestRedirect(Web)Filter`. Mind that a `HandlerExceptionResolver` or `@ControllerAdvice` handling every exception swallows it before the filter sees it.
- A post-login URI (`X-POST-LOGIN-SUCCESS-URI` / `X-POST-LOGIN-FAILURE-URI` header, `post_login_success_uri` / `post_login_failure_uri` parameter) outside `post-login-allowed-uri-patterns` is answered with `400`, without `Location`, without calling the `oauth2Login` failure handler and without opening or changing the session. The resolver's `InvalidRedirectionUriException` used to be handed to the redirect filter's failure handler (a `500`), and the session could already hold the success URI when the failure URI was the refused one. `SpringAddons(Server)OAuth2AuthorizationRequestResolver` now checks both URIs before storing anything and throws a new `InvalidPostLoginUriException` (a subclass of `InvalidRedirectionUriException`), answered by the new `AuthorizationRequestFailureHandler` set on the servlet `OAuth2AuthorizationRequestRedirectFilter`, and by the new `InvalidPostLoginUriWebFilter` inserted before the reactive `OAuth2AuthorizationRequestRedirectWebFilter`. Post-logout URI refusals are unchanged.
- Both responses are written by a new `OAuth2ClientRefusalWriter` (servlet) or `ServerOAuth2ClientRefusalWriter` (reactive) bean, which writes the status alone by default: expose your own to write a body (an RFC 9457 problem for instance). It receives the request, the response and an `OAuth2ClientRefusal` (its kind, the status the kind implies, and the exception which caused it). See [the manual](https://ch4mpy.github.io/spring-addons/oidc/client/#when-the-client-must-be-authorized-again-bff).
- `SpringAddonsOAuth2AuthorizationRequestResolver` no longer opens a session on requests which carry no post-login URI. It did on every request through the client filter-chain, the redirect filter calling it for each of them.

### `9.5.2`
Servlet context path and invalid (expired) servlet sessions ([#312](https://github.com/ch4mpy/spring-addons/issues/312), [#314](https://github.com/ch4mpy/spring-addons/issues/314)):

#### `spring-addons-starter-oidc`
- The default `Location` of `SpringAddonsInvalidSessionStrategy` keeps the servlet context path when `client-uri` has no path, or a path which does not end with it: with `client-uri: https://host` and `server.servlet.context-path: /gateway`, a stale session cookie on `/gateway/me` is answered with `https://host/gateway/me` (it was `https://host/me`, outside the application). A `client-uri` path ending with the context path (`https://host/gateway`) is still not repeated.
- Same for the default `Location` of `SpringAddonsAuthenticationEntryPoint` and `SpringAddonsServerAuthenticationEntryPoint` (used when `login-uri` is not set), and so for their `WWW-Authenticate` realm and response body: `https://host/gateway/login` instead of `https://host/login` in the example above, and `/gateway/login` instead of `/login` without `client-uri`. In reactive applications, the context path is `spring.webflux.base-path`.
- The `redirect_uri` of authorization requests, rebased on `client-uri` by `SpringAddons(Server)OAuth2AuthorizationRequestResolver`, no longer repeats the context path when the `client-uri` path ends with it: with `client-uri: https://host/gateway` and a `/gateway` context path, `https://host/gateway/login/oauth2/code/{registrationId}` (it was `https://host/gateway/gateway/login/oauth2/code/{registrationId}`).
- New `com.c4-soft.springaddons.oidc.client.invalid-session.pass-through-patterns` property, empty by default: requests matching one of these path patterns and holding a stale session cookie get a new session and proceed (an `InvalidSessionPassThroughFilter` is inserted before the `SessionManagementFilter`), instead of being answered with the `invalid-session` status and location. With `invalid-session.status: UNAUTHORIZED` and `pass-through-patterns: /me`, a BFF `/me` endpoint can answer "anonymous" to a browser reopened with an old cookie while the other routes answer `401` (as in the `bff` sample). Each matching request gets a new session: list only the routes which should open one, not all the `permit-all` routes a frontend may call in parallel.

### `9.5.0`
- Only one `client_credentials` flow at a time per registration and principal. The `AuthorizedClientService(Reactive)OAuth2AuthorizedClientManager` loads, authorizes and saves the authorized client without any synchronization, so when the access token is expired (or not acquired yet), each concurrent request sends its own token request: as many calls to the token endpoint as there are concurrent requests or batch jobs ([spring-security#11461](https://github.com/spring-projects/spring-security/issues/11461), where synchronization is left to the application). The `ClientCredentials(Reactive)OAuth2AuthorizedClientProvider` built by `spring-addons-starter-oidc` is now decorated with a new `SingleClientCredentialsFlow(Reactive)OAuth2AuthorizedClientProvider`, built on the same mechanism as `SingleRefreshTokenFlow(Reactive)OAuth2AuthorizedClientProvider`: the first request to reach the provider runs the flow and the others wait for its result. Configurable with `com.c4-soft.springaddons.oidc.client.single-client-credentials-flow.*`, see [the manual](https://ch4mpy.github.io/spring-addons/oidc/client/#concurrent-client-credentials-flows). Set `enabled` to `false` to restore the Spring Security behavior.
- `RefreshTokenFlowRegistry` is renamed `TokenFlowRegistry`, and its `flowKey` now accepts a context without authorized client or without refresh token. This only matters if you wrote your own decorator on top of it.

### `9.4.1`
Several JWT / opaque token authentication converters, or a single one under a name of its own ([#181](https://github.com/ch4mpy/spring-addons/issues/181)):

#### `spring-addons-starter-oidc`
- The default `jwtAuthenticationConverter` now backs off for any bean of type `Converter<Jwt, ? extends AbstractAuthenticationToken>` (`Converter<Jwt, ? extends Mono<? extends AbstractAuthenticationToken>>` in reactive applications), a plain `JwtAuthenticationConverter` for instance, whatever its name. It used to back off only for beans implementing spring-addons' own `(Reactive)JwtAbstractAuthenticationTokenConverter`, which left two candidates for the authentication manager resolver and failed the context with "expected single matching bean but found 2".
- With several converter beans, the one injected in the auto-configured filter chain is the `@Primary` one, or else the one named like the default (`jwtAuthenticationConverter`, `introspectionAuthenticationConverter` for introspection); the context fails to start otherwise. This is now documented and covered by tests.
- The servlet authentication manager resolver accepts a `Converter<Jwt, ? extends AbstractAuthenticationToken>` (it required exactly `Converter<Jwt, AbstractAuthenticationToken>`).
- Same fix for the default `authoritiesConverter`, which backed off only for a `ClaimSetAuthoritiesConverter` bean: an application bean typed `Converter<Map<String, Object>, Collection<? extends GrantedAuthority>>` left two candidates and, the injection parameter being named `authoritiesConverter`, the default was silently used instead of the application's. The default now backs off for any bean of that type; with several, the `@Primary` one or the one named `authoritiesConverter` is used.
- The unused `AuthenticationConverterMissingCondition` is removed.
- Documented that the reactive `csrfCookieWebFilter` default is conditional on the bean **name** (`WebFilter` is too broad a type to back off on): name yours `csrfCookieWebFilter` to replace it.

#### `spring-addons-starter-oidc-test`
- The mocked `clientRegistrationRepository` of `AddonsWebmvcTestConf` and `AddonsWebfluxTestConf` now backs off for any `ClientRegistrationRepository` (resp. `ReactiveClientRegistrationRepository`) bean. It backed off only for an `InMemory(Reactive)ClientRegistrationRepository`, so a test context importing an application repository of another type ended up with two.

#### `spring-addons-oauth2-test`
- `@WithJwt`, `@WithMockJwtAuth`, `@WithOpaqueToken` and `@WithMockBearerTokenAuthentication` get an `authenticationConverterBeanName` attribute to choose the converter bean to run. When it is not set, the annotations apply the rule above, and refuse to guess (with a message listing the candidates) when several converters are defined without a `@Primary` or the default name.
- The factories behind these annotations look the converter up in the test context when the `Authentication` is built. Their constructors now take a `ListableBeanFactory` instead of two `Optional<Converter<...>>`; only code instantiating them by hand is affected.
- `WithJwt.AuthenticationFactory#authentication(claims, headers, bearerString, authenticationConverterBeanName)` and `WithOpaqueToken.AuthenticationFactory#authentication(claims, bearerString, authenticationConverterBeanName)` overloads for parameterized tests.

### `9.4.0`
A code audit of every module, with fixes and the tests which were missing to catch them (`spring-addons-oauth2`, `spring-addons-starter-openapi` and `spring-addons-starter-recaptcha` had none). Highlights, by module:

#### `spring-addons-starter-oidc`
- **Security**: post-login and post-logout URIs provided by a user-agent are now refused when they are scheme-relative (`//evil.com/x`, `///evil.com/x`). Such URIs matched the default "path only" pattern (`^/.*$`) and both redirect strategies write the `Location` header verbatim, so a user-agent following the redirection ended up on another host. The check is centralized in `SpringAddonsOidcClientProperties.isAllowedRedirectionUri()`, the default relative pattern is now `^/(?!/).*$`, and the client host is `Pattern.quote()`d in the default absolute pattern (dots were wildcards).
- Bearer JWTs with an unknown or missing `iss` claim are answered with a `401` instead of a `500`: `NotAConfiguredOpenidProviderException` extends `OAuth2AuthenticationException`, a missing `iss` is an `InvalidBearerTokenException` (it was a `NullPointerException`), and the issuer handed to the JWT decoder factory is the configured one rather than the unverified claim.
- Reactive clients without `client-uri` sent a *relative* `redirect_uri` to the authorization server; like the servlet resolver, the URI resolved by Spring Security is now left untouched unless `client-uri` is set.
- Reactive authorization request resolver: no `NullPointerException` (500) on `/oauth2/authorization/{unknown-registration}`.
- Logout success handlers: no `ClassCastException` for OAuth2 logins without OpenID (reactive), and the post-logout URI is used for non-OIDC or unauthenticated users instead of a `302` without `Location` (servlet).
- Invalid session strategy (extracted to `SpringAddonsInvalidSessionStrategy`): a new session is created before answering, so that the user-agent stops presenting the expired cookie (it could loop on the default redirection to the requested URI); the context path is no longer duplicated in the `Location`; the query string is preserved.
- Authentication entry points no longer duplicate the `client-uri` path in the login `Location` (`https://host/bff//bff/login`).
- The auto-configured authorized client providers accept any `ClientRegistrationRepository` (a JDBC one, for instance), not only `InMemoryClientRegistrationRepository`.
- `X-RESPONSE-STATUS` header / `response_http_status` parameter: values which are not a known HTTP status code or name are ignored (they used to raise a `500`).
- `IsClientWithLoginCondition` binds `security-matchers` instead of evaluating a SpEL expression calling a deprecated `StringUtils` method.
- `com.c4-soft.springaddons.oidc.resourceserver.statless-sessions` is renamed `stateless-sessions`. The misspelled property is kept as a deprecated alias.
- The resource server auto-configuration is no longer evaluated when only `spring-security-oauth2-resource-server` is on the class-path without Spring Boot's `spring-boot-security-oauth2-resource-server`: it references the latter's `OAuth2ResourceServerProperties` in a bean signature, so the context used to fail with a `NoClassDefFoundError`. This bit OAuth2 clients pulling the Spring Security jar transitively, `spring-addons-starter-oidc-test` being one way to get it.
- Smaller fixes: robust authorities mapping for heterogeneous lists, null-safe failure handlers, reactive `ServerHttpRequestSupport.getUniqueHeader()` error signals, CSRF cookie web filter subscribed as part of the pipeline.

#### `spring-addons-oauth2-test`
- `@WithOidcLogin` ignored its `nameAttributeKey` attribute: the `DefaultOidcUser` was built without it, so `Authentication#getName()` always returned the `sub` claim, whatever the attribute said (`@WithOAuth2Login` did honor it). An application configured with `spring.security.oauth2.client.provider.*.user-name-attribute` now gets, in tests, the same name as at runtime.

#### `spring-addons-oauth2`
- Claim-sets and `OAuthentication` survive Java serialization: `DelegatingMap` was not `Serializable`, so an `OpenidClaimSet` / `OpenidToken` / `OAuthentication` stored in a serialized HTTP session (Spring Session, persisted or clustered sessions) came back with no claim at all. `DelegatingMap` also honors the `Map` contract for `equals()` / `hashCode()`.
- `SpringAddonsMethodSecurityExpressionRoot.get(Class)` had its type check reversed.
- `SpringAddonsMethodSecurityExpressionRoot` now extends `SecurityExpressionRoot<MethodInvocation>` and takes the `Authentication` supplier and the method invocation (as Spring Security 7's own `MethodSecurityExpressionRoot`); `SpringAddonsMethodSecurityExpressionHandler` takes a `BiFunction<Supplier<Authentication>, MethodInvocation, Root>` factory. The previous constructors are deprecated and keep reading the `SecurityContextHolder`.
- `OAuthentication.setAuthenticated(false)` is accepted, as the `Authentication` contract requires; `ClaimSet.getAsInstant()` accepts any `Number` and `Date`; `OpenidClaimSet.getName()` supports non-string username claims.
- The module only declares the dependencies it uses: `spring-security-oauth2-client`, `spring-boot`, `spring-boot-autoconfigure`, `spring-security-config`, `jakarta.servlet-api` and `reactor-core` are gone (declare `spring-security-oauth2-client` yourself if you relied on getting it transitively), `spring-security-oauth2-resource-server` is a regular dependency instead of an optional one.

#### `spring-addons-starter-rest`
- Basic authorization with `encoded-credentials` no longer fails every `RestClient` request with a `NoSuchElementException`.
- `forward-bearer` forwards the token of any `AbstractOAuth2TokenAuthenticationToken`, including `BearerTokenAuthentication` (introspecting resource servers sent no `Authorization` header).
- Proxies: `https_proxy` is honored (`https://` targets go through it and `http://` ones through `http_proxy`, each falling back to the other; single-proxy clients like `WebClient` use `https_proxy` first); `no_proxy` supports `*` wildcards and a leading-dot entry matches the domain itself; a system proxy URL without port defaults to its scheme port; the Jetty and HttpComponents proxies use the configured protocol (the Jetty "secure" flag was derived from the presence of a password); proxy credentials are registered with HttpComponents and Jetty so that the `407` of a CONNECT tunnel is answered; credentials of the system proxy are no longer sent to a proxy configured in properties.
- `WebClient` definitions log a warning for `http.*` properties they can't honor (`http-protocol-version`, `use-virtual-threads`, `http-client-builder-consumer-bean`, `client-http-request-factory-impl`).
- Clearer `RestMisconfigurationException`s: malformed `base-url` / `http_proxy`, HTTP Service group without `client`, missing `ReactiveOAuth2AuthorizedClientManager`.

#### `spring-addons-starter-openapi`
- Fixed for Spring Boot 4 (which no longer exposes `HttpMessageConverter` beans, so the enum values fell back to `name()` for everything) and enabled for reactive applications. Enum parameters (`@RequestParam`, `@PathVariable`, headers…) get the values the `ConversionService` accepts, bodies the values the application's HTTP message converters / codecs write. See the [README](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-openapi) for what springdoc-openapi 3.x / Jackson 3 fixed on their own and what this starter still fixes.
- springdoc-openapi `3.1.1`.

#### `spring-addons-starter-recaptcha`
- Starts without `http.*` properties (it failed with a `NullPointerException`), and reads Google's responses correctly (`error-codes` / `challenge_ts` were never mapped, and a failed validation was unreadable with Jackson 3).
- `checkV3(token, expectedAction)` verifies the action the token was generated for; validation errors are `ReCaptchaValidationException`s with the error codes, without echoing the token.
- The service is a `@ConditionalOnMissingBean` bean built from the application's `RestClient.Builder`, fails fast with an explicit message when `secret-key` is missing, and can be built from a ready `RestClient`. DTOs lost their all-args constructors, `V3ValidationResponseDto.getScore()` returns a nullable `Double`, `C4ReCaptchaSettings.getSiteverifyUrl()` returns a `URI`.

### `9.3.1`
- Only one `refresh_token` flow at a time per session. Most authorization servers rotate refresh tokens: the one which was used is revoked as soon as a new one is issued. When a user-agent sends parallel requests while the access token in session is expired, Spring Security fires one `refresh_token` flow per request, only one of them can succeed, and all the other requests are answered with a `401` ([spring-security#15145](https://github.com/spring-projects/spring-security/issues/15145), declined there as "not something the framework can solve generally"). The `RefreshToken(Reactive)OAuth2AuthorizedClientProvider` built by `spring-addons-starter-oidc` is now decorated with a new `SingleRefreshTokenFlow(Reactive)OAuth2AuthorizedClientProvider`: the first request to reach the provider runs the flow and the others wait for its result, so the authorization server sees a single token request and the refresh token is spent exactly once. Requests from other sessions hold other refresh tokens and keep being refreshed in parallel. The result of a flow is also shared for a short while after it completed, which covers the requests which had loaded the authorized client from the session just before the refreshed one was saved there. Configurable with `com.c4-soft.springaddons.oidc.client.single-refresh-token-flow.*`, see the [spring-addons-starter-oidc README](https://ch4mpy.github.io/spring-addons/oidc/client/#concurrent-refresh-token-flows) for details. Set `enabled` to `false` to restore the Spring Security behavior. Note that this de-duplicates flows inside a single JVM: behind a load balancer, use session affinity, or read the README section for hints on writing a cross-instance decorator of your own.

### `9.3.0`
- `spring-addons-starter-oidc` now picks the `(Reactive)OAuth2AuthorizedClientManager` implementation matching the flows declared with `spring.security.oauth2.client.registration.*` properties, instead of always building a `Default(Reactive)OAuth2AuthorizedClientManager`:
  - only `authorization_code` registrations: unchanged, a `Default(Reactive)OAuth2AuthorizedClientManager`
  - no `authorization_code` registration (a resource server consuming another resource server with `client_credentials`, typically): an `AuthorizedClientService(Reactive)OAuth2AuthorizedClientManager`, which needs no request and stores the authorized clients in the `(Reactive)OAuth2AuthorizedClientService`, so that tokens are reused across requests instead of being requested again for each of them
  - both: a new `PerRegistration(Reactive)OAuth2AuthorizedClientManager` delegating to one of the two above, depending on the flow of the registration to authorize
- `spring-addons-starter-oidc` now exposes a `HttpSessionOAuth2AuthorizedClientRepository` (or a `WebSessionServerOAuth2AuthorizedClientRepository` in a reactive application) when at least one registration uses `authorization_code`. This replaces the Spring Boot default, which keeps the authorized clients in a map local to the JVM: in a BFF, tokens now follow the session and are replicated by Spring Session and released when the session is closed.
- `spring-addons-starter-rest` now evicts a rejected authorized client from the store which actually holds it. The `RestClient` interceptor used to remove it from the `OAuth2AuthorizedClientRepository` only, which is a no-op for a registration whose tokens are kept in the `(Reactive)OAuth2AuthorizedClientService` (`client_credentials`, typically): the rejected token was sent again until it expired. A new `SpringAddons(Servlet|Server)AuthorizationFailureHandlerSupport` builds a handler removing the authorized client from every store in the context, rather than guessing which one backs a given registration. The repository removal is skipped when the request was issued outside of a request context (a scheduled task, for instance), where there is no HTTP session to remove it from.
- `spring-addons-starter-rest` now also applies that failure handler to the `WebClient` exchange filter function, in both servlet and reactive applications. It had none, so a rejected token was never evicted. `SpringAddons(Servlet|Server)WebClientSupport.registrationExchangeFilterFunction` takes an optional handler in a new overload, the existing signatures are unchanged.
- The servlet `OAuth2AuthorizedClientManager` auto-configured by `spring-addons-starter-oidc` now uses the `OAuth2AuthorizationFailureHandler` bean in the context, as its reactive counterpart already did.

As usual, all of these beans are `@ConditionalOnMissingBean`: exposing your own `(Reactive)OAuth2AuthorizedClientManager`, `(Server)OAuth2AuthorizedClientRepository` or `(Reactive)OAuth2AuthorizationFailureHandler` opts out.

### `9.2.0`
- [gh-302](https://github.com/ch4mpy/spring-addons/issues/302) `RestClient`/`WebClient`: reuse the `ClientHttpRequestFactoryBuilder` (or `ClientHttpConnector` builder) auto-configured by Spring Boot from `spring.http.clients.*` properties and any `ClientHttpRequestFactoryBuilderCustomizer` bean, instead of silently overriding it. `ssl-bundle` can now be combined with proxy/timeouts customization on the same client instead of one silently discarding the other. See the [migration guide](https://github.com/ch4mpy/spring-addons/tree/master/migrate-to-9.2.0.md) for details.
- [gh-305](https://github.com/ch4mpy/spring-addons/issues/305) Back `@ImportHttpServices` HTTP Service groups with an already auto-configured REST client, so that the group's `@HttpExchange` proxies share its base URL, headers, authorization and request factory / connector. See [spring-addons-starter-rest README](https://ch4mpy.github.io/spring-addons/rest/usage/#backing-importhttpservices-groups-with-an-auto-configured-client) for details.
- Follow-up to gh-305: a group backed by `com.c4-soft.springaddons.rest.group.<name>` now keeps honoring `spring.http.serviceclient.<name>.*` (Spring Boot's own per-group connect-timeout, read-timeout, redirects, cookie-handling and SSL bundle) as a fallback, instead of it being silently discarded by the referenced client-id's request factory / connector.
- Support the `ReactorClientHttpRequestFactoryBuilder` and `SimpleClientHttpRequestFactoryBuilder` implementations auto-configured by Spring Boot 4, in addition to HttpComponents, JDK and Jetty. A `RestMisconfigurationException` is still thrown for any other builder type.
- Transient dependencies defined by Boot `4.1.1`

### `9.1.5`
- `RestClient`: auto-configure with properties the HTTP protocol version and usage of Virtual threads. Supported only for the JDK and Jetty implementations.
- `RestClient`: declare in properties a `Consumer<?>` bean to use for post-processing the HttpClient builder (`java.net.http.HttpClient.Builder`, `org.apache.hc.client5.http.impl.classic.HttpClientBuilder`, or `org.eclipse.jetty.client.HttpClient` depending on the implementation configured)

Thank [@SlobodianBohdan](https://github.com/SlobodianBohdan) for these features.


### `9.1.4`
- Transient dependencies defined by Boot `4.0.7`

### `9.1.3`
- Transient dependencies defined by Boot `4.0.6`

### `9.1.2`
- [gh-294](https://github.com/ch4mpy/spring-addons/issues/294) Customize CSRF header name
- Transient dependencies defined by Boot `4.0.5`

### `9.1.1`
- [gh-291] Ease the configuration of the RestTemplate instance used during OpenID configuration & JWK-set retrieval:
```java
@Bean
DefaultSpringAddonsJwtDecoderFactory springAddonsJwtDecoderFactory() {
  var restOperations = new RestTemplate();
  // further configuration of the RestTemplate to use during OpenID connect configuration
  // retrieval: timeouts, SSL bundles, HTTP proxy, ...
  return new DefaultSpringAddonsJwtDecoderFactory(restOperations);
}
```
- Transient dependencies defined by Boot `4.0.3`

### `9.0.5-M1`
- [gh-284](https://github.com/ch4mpy/spring-addons/issues/284) Configurable Back-Channel `LogoutHandler` bean

### `9.0.4-M1`
- enable overriding the default HTTP status of OAuth2 client responses with `response_http_status` request parameter (in addition to `X-RESPONSE-STATUS` header). This enables to ask a specific status for instance when setting the `location` of a browser tab, or the action of a `<form>` tag.

### `9.0.3-M1`
- Apply `isSecure` (https instead of http) and `csrf` to MockMvcSupport when using `.get(...)`, `.post(...)`, etc.

### `9.0.2-M1`
- Add SSL bundle auto-configuration for `RestClient` and `WebClient`. See [the manual](https://ch4mpy.github.io/spring-addons/rest/ssl-bundles/) for details.

### `9.0.0-M1`
- [gh-281](https://github.com/ch4mpy/spring-addons/issues/281) Compatibility with Spring Boot 4

## `8.x`
For Spring Boot 3

### `8.6.0`
A minor version: the contract of `SpringAddons(Reactive)JwtDecoderFactory` changes ([#318](https://github.com/ch4mpy/spring-addons/issues/318), see below).

- `spring-addons-starter-oidc`: a resource server answers `401` (`WWW-Authenticate: Bearer error="invalid_token"`) instead of `500` to a bearer token without the username claim nor `sub`, as in `9.6.0` ([#319](https://github.com/ch4mpy/spring-addons/issues/319)). Such a token is still refused.
- `spring-addons-starter-oidc`: OAuth2 clients with `oauth2Login` (BFF), as in `9.6.0` ([#320](https://github.com/ch4mpy/spring-addons/issues/320)). New `client-authorization-required.enabled` property, `false` by default: when `true`, a `ClientAuthorizationException` for the registration the user logged in with (no authorized client, or a refresh refused by the authorization server) logs the session out and is answered `401` instead of a redirection to the authorization server or a `500`. A post-login URI outside `post-login-allowed-uri-patterns` is answered `400` instead of `500`, without touching the session. Both responses are written by a replaceable `OAuth2ClientRefusalWriter` / `ServerOAuth2ClientRefusalWriter` bean.
- `spring-addons-starter-oidc`: RFC 9068 access tokens (`typ: at+jwt`), as in `9.6.0` ([#318](https://github.com/ch4mpy/spring-addons/issues/318)):
  - The auto-configured JWT decoders now accept them, as well as plain JWTs (`typ: JWT` or no `typ` header). Before, they were refused with a `401` unless the application defined its own decoder factory.
  - New `com.c4-soft.springaddons.oidc.ops[].typ` property: the accepted `typ` values, compared case-insensitively, `jwt,at+jwt` by default. A value and the same value with an `application/` prefix are the same media type. `typ: at+jwt` accepts only tokens typed `at+jwt`: it checks the header, not the claims RFC 9068 requires. A missing or blank `typ` header is accepted only when the list contains `JWT` (or `application/jwt`), and an empty list restores the default.
  - Spring Security 6.5's Nimbus processor accepts only `typ: JWT` (or no `typ`) by default. The decoders now check the configured values in that processor (`SpringAddonsJwtValidators.joseTypeVerifier`), and again in a `JwtTypeValidator` (`SpringAddonsJwtValidators.typValidator`). So `typ` stays checked when an application replaces the validator of a decoder with Spring Security's own defaults, which have no `typ` validator in 6.5. See the [starter README](https://github.com/ch4mpy/spring-addons/tree/8.5/spring-addons-starter-oidc#1-1-8).
  - **Breaking**: `SpringAddons(Reactive)JwtDecoderFactory` lose their three-argument `create`. Their only method is now `create(jwkSetUri, issuer, audience, typ)`: a lambda `(jwkSetUri, issuer, audience) -> ...` becomes `(jwkSetUri, issuer, audience, typ) -> ...`, and a lambda or an implementation compiled against an earlier version fails with an `AbstractMethodError` when the first token is decoded. A factory which ignores `typ` makes the property ineffective for its tokens: the Javadoc of both interfaces shows the migration of such a lambda, and a `typ` aware Nimbus decoder. Code calling `create` on the interfaces passes the `typ` values (`List.of("jwt")` keeps the behavior of earlier versions, `OpenidProviderProperties.DEFAULT_TYP` is the new default), and fails with a `NoSuchMethodError` when compiled against an earlier version. `DefaultSpringAddons(Reactive)JwtDecoderFactory` keep a three-argument `create`, deprecated and now `final`, which applies `DEFAULT_TYP` (`at+jwt` accepted, unlike before): a subclass overriding it fails to compile, or to load when compiled against an earlier version, instead of being silently skipped. Override the four-argument `create`, which returns the Nimbus decoder, so that an override can add validators with `SpringAddonsJwtValidators.createDefault(issuer, audience, typ, additionalValidators...)`.
- `spring-addons-starter-rest`: Spring AOT (`spring-boot:process-aot`, native images) with REST clients, as in `9.7.1` ([#341](https://github.com/ch4mpy/spring-addons/issues/341)): the client bean definitions no longer embed the resolved `SystemProxyProperties` and `SpringAddonsRestProperties`, which AOT can't write as code (the client factory beans bind them from the environment when they create their client, with the same values), and the bean definition registry post-processors stay out of the AOT generated code, where they registered the clients a second time at startup. As for any bean definition under AOT, the clients, their type, whether they expose a builder and whether they use OAuth2 are those of the build-time environment; their configuration (base URL, proxy, headers...) comes from the runtime environment.
- `spring-addons-starter-recaptcha`: the auto-configured `C4ReCaptchaValidationService` no longer fails to start with a second `SystemProxyProperties` or `RestClient.Builder` bean (a single `spring-addons-starter-rest` client declared with `expose-builder` was enough), as in `9.7.1` ([#344](https://github.com/ch4mpy/spring-addons/issues/344)): it binds `SystemProxyProperties` from the environment instead of reading the bean, and uses the application's `RestClient.Builder` when it is unique or primary, a default builder otherwise.
- `spring-addons-starter-recaptcha`: the auto-configuration registers the reflection hints Jackson needs to bind the `siteverify` responses in a GraalVM native image, as in `9.7.1` ([#345](https://github.com/ch4mpy/spring-addons/issues/345)).
- `spring-addons-oauth2`: a `RuntimeHintsRegistrar` registers the constructors of the JsonPath functions, which JsonPath creates by reflection: a claim path using `keys()`, `first()`, `concat()`... failed in a native image, as in `9.7.1` ([#346](https://github.com/ch4mpy/spring-addons/issues/346)).
- `spring-addons-oauth2`: a `RuntimeHintsRegistrar` registers the public methods of `SpringAddonsMethodSecurityExpressionRoot`, which SpEL calls by reflection: with `SpringAddonsMethodSecurityExpressionHandler`, `this`, `returnObject` and `filterObject` failed in a native image, as in `9.7.1` ([#347](https://github.com/ch4mpy/spring-addons/issues/347)). The methods an application adds in its own expression root need hints from the application (see the handler's Javadoc).

### `8.5.0`
The `8.5.x` line is the Spring Boot `3.5.x` counterpart of `9.4.x`: every fix and improvement published on `9.1.2` to `9.4.1` which is not specific to Spring Boot 4 is ported to it (see the `9.x` sections above for the details of each). Notably:
- `spring-addons-starter-oidc`: the security fixes of `9.4.0` (scheme-relative post-login / post-logout URIs refused, `401` instead of `500` for JWTs with an unknown or missing issuer), the reactive `redirect_uri` and registration-id fixes, logout success handlers, invalid session strategy, authentication entry points, redirect strategies, per-flow authorized client managers ([gh-307](https://github.com/ch4mpy/spring-addons/pull/307)), concurrent refresh-token flows ([gh-308](https://github.com/ch4mpy/spring-addons/pull/308)), configurable CSRF header name ([gh-294](https://github.com/ch4mpy/spring-addons/issues/294)), `resourceserver.statless-sessions` renamed `stateless-sessions` (deprecated alias kept), and the authentication / authorities converters selection of `9.4.1` ([#181](https://github.com/ch4mpy/spring-addons/issues/181)).
- `spring-addons-starter-rest`: `RestClient` protocol version, virtual threads and per-client customizer ([gh-298](https://github.com/ch4mpy/spring-addons/issues/298)), reuse of the `ClientHttpRequestFactoryBuilder` / `ClientHttpConnectorBuilder` auto-configured by Spring Boot from `spring.http.client.*` / `spring.http.reactiveclient.*` ([gh-302](https://github.com/ch4mpy/spring-addons/issues/302), see [migrate-to-8.5.0.md](https://github.com/ch4mpy/spring-addons/tree/8.5/migrate-to-8.5.0.md)), Reactor and Simple request factories, `https_proxy` and `no_proxy` wildcards, proxy credentials for HTTPS tunnels, Basic authorization and Bearer forwarding fixes.
- `spring-addons-oauth2`: serializable claim-sets and `OAuthentication`, `ClaimSet.getAsInstant()` / `OpenidClaimSet.getName()` robustness, method security expression root built from the supplied `Authentication`.
- `spring-addons-oauth2-test` and `spring-addons-starter-oidc-test`: `@WithOidcLogin` honors `nameAttributeKey`, `authenticationConverterBeanName` on the JWT and opaque token annotations, mocked client registration repository backing off for any `(Reactive)ClientRegistrationRepository` bean.
- `spring-addons-starter-openapi`: reactive applications supported, enum values resolved from what the application actually (de)serializes. `spring-addons-starter-recaptcha`: startup and response mapping fixes, with tests.

Specific to this line:
- The library modules now declare `org.jspecify:jspecify` (optional) for the nullability annotations used since `9.x`.
- With the Jetty implementation and an explicit `http-protocol-version`, a dedicated Jetty `HttpClient` is built for the client (Spring Boot 3.5's `JettyClientHttpRequestFactoryBuilder` has no hook to swap the transport for HTTP/2): customizers registered on the context `ClientHttpRequestFactoryBuilder` are not applied to it.
- The constructors of the test annotation factories taking `Optional` converters are kept as deprecated shims (`9.4.1` replaced them with one taking a `ListableBeanFactory`).
- `@ImportHttpServices` HTTP Service groups (Spring Framework 7) and the new Boot 4 samples are not part of this line.
- Transient dependencies defined by Boot `3.5.16`

### `8.4.0`
The `8.4.x` line is the Spring Boot `3.4.x` counterpart of `8.5.0` (and so of `9.4.x`): same content as `8.5.0` above, on Boot `3.4.13`. When coming from `8.1.x`, see [migrate-to-8.4.0.md](https://github.com/ch4mpy/spring-addons/tree/8.4/migrate-to-8.4.0.md).

Specific to this line:
- Spring Boot 3.4 has no reactive `ClientHttpConnectorBuilder` / `ClientHttpConnectorSettings` (they came with 3.5): for `WebClient` beans, `spring-addons-starter-rest` reuses the auto-configured `ClientHttpConnector` bean as-is when no spring-addons customization (proxy, timeouts, SSL bundle, disabled certificates validation) is required, and builds a dedicated Reactor Netty connector otherwise (`spring.http.reactiveclient.*` does not exist on Boot 3.4). The `RestClient` side is identical to `8.5.0`.
- Transient dependencies defined by Boot `3.4.13`

### `8.1.25`
- Transient dependencies defined by Boot `3.5.11`
- [gh-291] Ease the configuration of the RestTemplate instance used during OpenID configuration & JWK-set retrieval:
```java
@Bean
DefaultSpringAddonsJwtDecoderFactory springAddonsJwtDecoderFactory() {
  var restOperations = new RestTemplate();
  // further configuration of the RestTemplate to use during OpenID connect configuration
  // retrieval: timeouts, SSL bundles, HTTP proxy, ...
  return new DefaultSpringAddonsJwtDecoderFactory(restOperations);
}
```

### `8.1.24`
- [gh-286](https://github.com/ch4mpy/spring-addons/pull/286) Extended CSRF cookie customization via a new `Cookie[Server]CsrfTokenRepositoryPostProcessor` interface for an optional bean. Sample usage:
```java
@Bean
CookieCsrfTokenRepositoryPostProcessor csrfCookiePostProcessor() {
  return csrfCookieRepo -> {
    csrfCookieRepo.setCookieCustomizer(csrfCookie -> csrfCookie.sameSite("Strict"));
    return csrfCookieRepo;
  };
}
```

### `8.1.23`
- [gh-284](https://github.com/ch4mpy/spring-addons/issues/284) Configurable Back-Channel `LogoutHandler` bean
- Boot `3.5.5` as transient dependency

### `8.1.22`
- enable overriding the default HTTP status of OAuth2 client responses with `response_http_status` request parameter (in addition to `X-RESPONSE-STATUS` header). This enables to ask a specific status for instance when setting the `location` of a browser tab, or the action of a `<form>` tag.

### `8.1.21`
- Apply `isSecure` (https instead of http) and `csrf` to MockMvcSupport when using `.get(...)`, `.post(...)`, etc.

### `8.1.20`
- Add SSL bundle auto-configuration for `RestClient` and `WebClient`. See [the manual](https://ch4mpy.github.io/spring-addons/rest/ssl-bundles/) for details.
- Transitive dependencies manage by Spring Boot `3.5.4`

### `8.1.18`
- Transitive dependencies manage by Spring Boot `3.5.3` (after the regression on application properties in `3.5.1` & `3.5.2`)

### `8.1.16`
- [gh-276](https://github.com/ch4mpy/spring-addons/issues/276) Some authorization servers allow the definition of roles containing spaces or even commas. `ConfigurableJwtGrantedAuthoritiesConverter` now splits on ` ` (space) or `,` only `String` claims (and not the values of `List<String>` claims any more).

### `8.1.15`
- [gh-271](https://github.com/ch4mpy/spring-addons/issues/271) `RestClient` & `WebClient` auto-configured by `spring-addons-starter-rest` now scope tokens issued with client credentials to the application (Spring Security's default is user, which is a waste of resources and a source of latency).

### `8.1.14`
- [gh-273](https://github.com/ch4mpy/spring-addons/issues/273): Use `servlet.context-path` or `webflux.base-path` when building default OAuth2 URIs. Starting from Spring Boot `3.5.0`, the OAuth2 URIs are relative by default, which solves compatibility issues with reverse proxies. Only the post-logout URI should contain an authority as it is provided to the authorization server so that it redirects back to the UI after RP-Initiated Logout (⚠️ when removing the `client-uri` property or when setting it with a relative URI, set the `post-login-redirect-host` with a URI containing an authority). The URIs built by spring-addons are now using the 1st provided value in the following order:
  - `spring-addons-starter-oidc`'s `client-uri` property
  - Spring Boot Web's `server.servlet.context-path` or `server.webflux.base-path` depending on the application type
  - `/`
- Spring Boot `3.5.0` to manage default transitive dependencies (designed to work with Spring Cloud `2025.0.0`)

### `8.1.13`
- [gh-267](https://github.com/ch4mpy/spring-addons/issues/267) Prevent [Open Redirect (CWE-601)](https://cwe.mitre.org/data/definitions/601.html) attacks. The post login/logout URIs must now be part of whitelists defined with `post-login-allowed-uri-patterns` and `post-logout-allowed-uri-patterns` properties. For backward compatibility, if these properties are left blank, all post login/logout URIs composed of only a path (no scheme / authority) as well as those with the same scheme and authority as the `client-uri` property are allowed.

Sample configuration stricter than defaults:
```yaml
reverse-proxy: https://localhost

com:
  c4-soft:
    springaddons:
      oidc:
        client:
          client-uri: ${reverse-proxy}/bff
          post-login-allowed-uri-patterns:
          # Each entry is compiled into a java.util.regex.Pattern
          # The following is stricter than the defaults, which are ^${reverse-proxy}(/.*)?$ and ^/.*$
          - ^${reverse-proxy}/ui(/.*)?$
          - ^/ui(/.*)?$
          post-login-redirect-path: /ui/greet
          post-logout-allowed-uri-patterns:
          - ^${reverse-proxy}/ui(/.*)?$
          - ^/ui(/.*)?$
          post-logout-redirect-path: /ui/
```
Each `post-login-allowed-uri-patterns`/`post-logout-allowed-uri-patterns` entry is compiled into a `java.util.regex.Pattern`.

`post-login-redirect-host`, `post-login-redirect-path`, `post-logout-redirect-host`, and `post-logout-redirect-path` are validated at startup. An exception is thrown in case of mismatch.

In case of mismatch of post login/logout headers & request params, the authentication request is answered with a `401`.

### `8.1.12`
- Configurable CSRF cookie name and path to solve collisions in case of multiple applications served from the same host. Using a custom cookie name is usually enough and easier as browsers' security will require the cookie path to be a prefix (for instance `/foo`) shared by:
  - the UI assets, for the CSRF token value to be accessible from the SPA Javascript (for instance `/foo/ui/**`)
  - the backend secured with `oauth2Login`, for the cookie to be attached with the request to this backend (for instance `/foo/bff/v1/**`)
- Boot `3.4.5` as default transient dependency

### `8.1.11`
- [gh-264](https://github.com/ch4mpy/spring-addons/pull/264) Use `RestClient.Builder` and `WebClient.Builder` exposed by the "official" Boot starter as base for those exposed by `spring-addons`

### `8.1.10`
- [gh-263](https://github.com/ch4mpy/spring-addons/pull/263) Support empty security context with WebClient auto-configured with `forward-bearer=true`

### `8.1.9`
- [gh-258](https://github.com/ch4mpy/spring-addons/issues/259) Class cast exception with `@WithMockJwtAuth` meta-annotaions

### `8.1.8`
- [gh-254](https://github.com/ch4mpy/spring-addons/issues/254) Inject the authorized client manager and repository to SpringAddonsRestClientBeanDefinitionRegistryPostProcessor only when OAuth2 authorization is configured to use a registration.

### `8.1.7`
- [gh-253](https://github.com/ch4mpy/spring-addons/issues/253) Fix the scope of `spring-security-config` which was declared twice in `spring-addons-oauth2`, `spring-addons-oauth2-test` and `spring-addons-starter-oidc` poms: once with `compile` and a then as `optional` & `provided`. Only the 2nd is necessary, so removed 1st.

### `8.1.5`
- [gh-249](https://github.com/ch4mpy/spring-addons/issues/249) Add a property to disable SSL certificates validation for auto-configured REST clients. When `client-http-request-factory-impl=jdk`, only root authority validation is disabled (not the hostname, so the certificate CN or altnames must match the URL hostame). For other request factory implementations (`jdk` and `jetty`), both root authority and hostname validations are disabled.
- Bump transient dependency on Spring Boot to `3.4.4`

### `8.1.4`
- [gh-247](https://github.com/ch4mpy/spring-addons/issues/247) `WebClient` beans auto-configured by `spring-addons-starter-rest` should take the `(Reactive)OAuth2AuthorizedClientManager` from the application context instead of building one from authorized client service and repo.

### `8.1.3`
- Boot `3.4.3` as transient dependency

### `8.1.2`
- restore the custom `ServerCsrfTokenRequestAttributeHandler` for reactive applications configured with `HttpOnly=false` CSRF cookie

### `8.1.1`
- Drop the multi-tenancy support for `oauth2Login`. Spring Security is way too targetted to single tenancy and the work-arounds are a nightmare to maintain. So, when configuring more than one `registration` with `authorization_code`, make sure that a user is logged out before allowing him to log in again. The `resource-server_with_ui` is modified with this new paradigm.
- Fix the URIs generated by the default `InvalidSessionStrategy` introduced in `8.1.0`
- Switch from the deprecated `OAuth2AuthorizedClientProvider` (using `RestTemplate`) to the recent ones using `RestClient`
- Make the `RestClient`/`WebClient` used by the `(Reactive)OAuth2AuthorizedClientProvider` [easily configurable](https://ch4mpy.github.io/spring-addons/oidc/faq/#how-to-configure-the-authorized-client-manager-to-go-through-an-http-proxy)

### `8.1.0`
- Change the default `InvalidSessionStrategy` in the auto-configured security filter chain for servlets with `oauth2Login`. The new behavior is to create a new (anonymous) session and redirect to the same URI (retry with a new session cookie). This sensible default in most cases (including the servlet version of Spring Cloud Gateway configured as an OAuth2 BFF) and can be modified with `invalid-session` properties. For instance, to return a `401` with a `Location` header pointing to the `/login` endpoint (which should be included among `security-matcher` and `permit-all`):
```yaml
com:
  c4-soft:
    springaddons:
      oidc:
        ops:
        - iss: ${sso-issuer}
          authorities:
          - path: $.realm_access.roles
        client:
          client-uri: ${gateway-uri}
          security-matchers:
          - /login/**
          - /oauth2/**
          - /logout/**
          permit-all:
          - /login/**
          - /oauth2/**
          invalid-session:
            location: ${gateway-uri}/login
            status: UNAUTHORIZED
```
- `com.c4-soft.springaddons.oidc.client.oauth2-redirections.invalid-session-strategy` is removed (replaced by `com.c4-soft.springaddons.oidc.client.invalid-session.status`)
- Make `ClientHttpRequestFactory` configurable in `spring-addons-starter-rest`: 
  - if the application conf contains such a bean, none is auto-configured
  - the default implementation for the auto-configured bean (`JdkClientHttpRequestFactory`) can be switched to `HttpComponentsClientHttpRequestFactory` (requires `org.apache.httpcomponents.client5:httpclient5` to be on the class-path) or `JettyClientHttpRequestFactory` (requires `org.eclipse.jetty:jetty-client` to be on the class-path) using properties:
```yaml
com:
  c4-soft:
    springaddons:
      rest:
        client:
          machin-client:
            http:
              # requires org.apache.httpcomponents.client5:httpclient5 to be on the class-path
              client-http-request-factory-impl: http-components
          bidule-client:
            http:
              # requires org.eclipse.jetty:jetty-client to be on the class-path
              client-http-request-factory-impl: jetty
```
- Spring Boot `3.4.2` as transitive dependency

### `8.0.3`
- Support multiple `FormattingConversionService` in `spring-addons-starter-openapi` (when using `spring-boot-starter-data-rest` for instance, there are at least two)

### `8.0.2`
- Replace SimpleClientHttpRequestFactory with JdkClientHttpRequestFactory in auto-configured RestClient to support PATCH requests
- Remove the chunk-size configuration property (it is ignored by most underlying HTTP clients)

### `8.0.1`
- Auto-configure static headers with `spring-addons-starter-rest`. Sample:
```yaml
com:
  c4-soft:
    springaddons:
      rest:
        client:
          greet-client:
            base-url: ${client-uri}/api
            headers:
              X-API-KEY: change-me
```
- Fix the token params for apps without `oauth2Login` and the new `com.c4-soft.springaddons.oidc.client.token-params` property (the params where applied only with the deprecated `com.c4-soft.springaddons.oidc.client.token-request-params`)

### `8.0.0`
- [`spring-addons-starter-rest`](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-rest) now expose as `@Bean` some `RestClient` and `WebClient` instances (or builders) with the following configured using application properties:
  - Base URI
  - `Basic` or `Bearer` authorization. For the second, with a choice of using an OAuth2 client registration or forwarding the access token in the security context.
  - Connection & read timeouts
  - HTTP or SOCKS proxy, with consideration of the standard `HTTP_PROXY` and `NO_PROXY` environment variables (finer-grained configuration can be applied with custom properties)
- [`spring-addons-starter-oidc`](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-oidc) auto-configuration for `oauth2Login` is improved with:
  - Working [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), even with cookie-based CSRF protection and `logout+jwt` tokens (which makes it finally usable with [OAuth2 BFF](https://www.baeldung.com/spring-cloud-gateway-bff-oauth2) & [Keycloak](https://www.baeldung.com/spring-boot-keycloak)).
  - Configurable status for unauthorized requests. The default is still `302 Found` (redirect to login), but it's a snap to change it to `401 Unauthorized` (like REST APIs should return, even stateful ones).
- `OAuthentication` now extends `AbstractOAuth2TokenAuthenticationToken` for a better integration with the rest of the Spring Security ecosystem. See the [migration guide](https://github.com/ch4mpy/spring-addons/tree/master/migrate-to-8.0.0.md) for details.

## `7.x` Branch
For Spring Boot 3.3.x.

`spring-addons-starter-rest` provides *"incubating"* tooling for `RestClient`, `WebClient` and `@HttpExchange` proxy generation.

### `7.8.12`
- Fix some issues related to `clientUri` and RP-Initiated Logout on **servlets** with `oauth2Login`

### `7.8.11`
- Boot `3.3.4` as transitive dependency

### `7.8.10`
- Boot `3.3.3` as transitive dependency

### `7.8.9`
- Fix [gh-226](https://github.com/ch4mpy/spring-addons/issues/226): broken introspection response parsing in reactive applications

### `7.8.8`
- Boot `3.3.2` as transitive dependency

### `7.8.7`
- Refactor CORS configuration:
  - expose a `Cors(Web)Filter` bean instead of configuring the `(Server)HttpSecurity` independently for client and resource server `Security(Web)FilterChain` with CORS config
  - deprecate `com.c4-soft.springaddons.oidc.client` and `com.c4-soft.springaddons.oidc.resourceserver` in favor of `com.c4-soft.springaddons.oidc` (the filter applies to all requests, and is the same whatever the filter-chain securing a given request)
  - for backward compatibility, all 3 configuration sources are merged into a single collection
  - a default `Cors(Web)Filter` bean is configured only if some CORS configuration properties are present (same as before) and if no `Cors(Web)Filter` bean is registered already (this is new)In other words, regarding CORS, `spring-addons` backs-of if a CORS filter is registered in application already, or if spring-addons CORS conf properties are omitted
```java
com:
  c4-soft:
    springaddons:
      oidc:
        cors:
        - path: /machin/**
          allowed-origin-patterns: "*"
        - path: /truc/**
          allowed-origin-patterns:
          - "http://localhost:4200"
          - "http://*.chose.com"
```

### `7.8.6`
- Fix [gh-203](https://github.com/ch4mpy/spring-addons/issues/203): CSRF protection for SPAs on `spring-cloud-gateway` was breaking  requests forwarding when content-type was `application/x-www-form-urlencoded`

### `7.8.5`
- Fix [gh-219](https://github.com/ch4mpy/spring-addons/issues/219): cast timestamp claims to `Long` instead of `Integer` in `@WithJwt` Authentication factory

### `7.8.4`
- Spring Boot `3.3.1` and Cloud `2023.0.2` as transitive dependencies

### `7.8.2`
- Add a configuration property for the internal URI used during Back-Channel Logout to actually disconnect the user

### `7.8.1`
- Fix default authorization failure handler auto-configuration
- Add a `error` query parameter to authorization failure URI

### `7.8.0`
- Spring Boot `3.3.0` as transitive dependency

### `7.7.0`
- [gh-213](https://github.com/ch4mpy/spring-addons/issues/213): native-images compatibility:
  - add missing `@NestedConfigurationProperty` to `SpringAddonsOidcProperties#client` and `SpringAddonsOidcProperties#resourceserver`
  - declare all other `@ConfigurationProperty` as nested classes of either `SpringAddonsOidcProperties`, `SpringAddonsOidcClientProperties` or `SpringAddonsOidcResourceServerProperties`

### `7.6.11`
- Spring Boot `3.2.4`

### `7.6.10`
- Improve the declaration of additional parameters for authorization and token requests:
```yaml
com:
  c4-soft:
    springaddons:
      oidc:
        client:
          authorization-request-params:
            auth0-confidential-user:
            - name: audience
              value: demo.c4-soft.com
          token-request-params:
            auth0-confidential-user:
            - name: audience
              value: demo.c4-soft.com
```
becomes:
```yaml
com:
  c4-soft:
    springaddons:
      oidc:
        client:
          authorization-params:
            auth0-confidential-user:
              audience: demo.c4-soft.com
          token-params:
            auth0-confidential-user:
              audience: demo.c4-soft.com
```
For backward compatibility, the enhanced syntax is available from new parameters (`authorization-request-params` => `authorization-params` and `token-request-params` => `token-params`).

Note that multi-valued parameters are correctly handle for token endpoints, but there is a limitation in the way Spring's `OAuth2AuthorizationRequest` additional params are processed forcing to use single-valued parameters. If providing with a string array in spring-addons `authorization-params` properties, it is joined using comas.

- `SpringAddons(Server)OAuth2AuthorizationRequestResolver` now exposes `getOAuth2AuthorizationRequestCustomizer(HttpServletRequest request, String clientRegistrationId)`. To add parameters depending on the request, in addition to the PKCE token (if enabled) and "static" parameters defined in spring-addons properties, you can expose something like:
```java
@Component
public class MyOAuth2AuthorizationRequestResolver extends SpringAddonsOAuth2AuthorizationRequestResolver {

	public MyOAuth2AuthorizationRequestResolver(
			OAuth2ClientProperties bootClientProperties,
			ClientRegistrationRepository clientRegistrationRepository,
			SpringAddonsOidcClientProperties addonsClientProperties) {
		super(bootClientProperties, clientRegistrationRepository, addonsClientProperties);
	}

	@Override
	protected Consumer<Builder> getOAuth2AuthorizationRequestCustomizer(HttpServletRequest request, String clientRegistrationId) {
		return new CompositeOAuth2AuthorizationRequestCustomizer(
				getCompositeOAuth2AuthorizationRequestCustomizer(clientRegistrationId),
				new MyDynamicCustomizer(request));
	}

	static class MyDynamicCustomizer implements Consumer<OAuth2AuthorizationRequest.Builder> {
		private final HttpServletRequest request;

		public MyDynamicCustomizer(HttpServletRequest request) {
			this.request = request;
		}

		@Override
		public void accept(OAuth2AuthorizationRequest.Builder authorizationRequest) {
			authorizationRequest.additionalParameters(params -> {
				// TODO: add parameters depending on the request
			});
		}
	}
}
```

### `7.6.8`
- [gh-196](https://github.com/ch4mpy/spring-addons/pull/196) Fix NullPointerException when an HTTP request does not have an X-XSRF-TOKEN header in reactive clients configured with XSRF protection

### `7.6.7`
- Fix gh-195: RP-Initiated Logout disabling condition was incorrectly modified (not working when logout conf was missing)

### `7.6.6`
- [gh-195](https://github.com/ch4mpy/spring-addons/pull/195) Fix the possibility to override the logout request uri (end_session endpoint)

### `7.6.5`
- [gh-192](https://github.com/ch4mpy/spring-addons/issues/192) `spring-security-oauth2-resource-server`, `spring-security-oauth2-client` and `spring-webflux` should be `optional` dependencies

### `7.6.4`
- add [a micro-starter](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-openapi) to walk around [`springdoc-openapi` limitations with enums](https://github.com/springdoc/springdoc-openapi/issues/2494) (only for servlets for now)

### `7.6.3`
- Spring Boot 3.2.3
- add `com.c4-soft.springaddons.oidc.client.pkce-forced` property. Default to `false`. When `true`, PKCE is used by  clients for authorization-code flows, even by confidential clients
- move [the BFF tutorial to Baeldung](https://www.baeldung.com/spring-cloud-gateway-bff-oauth2). It is also refreshed and now contains sample implementations for React (Next.js) and Vue (Vite).

### `7.6.0`
- move the experimental support for `RestClient` and `WebClient` to a dedicated starter: [`spring-addons-starter-rest`](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-rest). The reasons for that are:
  * `spring-addons-starter-oidc` is not necessary to use this helpers
  * OAuth2 authorization is optional for REST clients

### `7.5.4`
- experimental support beans for `RestClient` and `WebClient`

### `7.5.3`
- [gh-188](https://github.com/ch4mpy/spring-addons/issues/188) Fix unnecessarily required audience in `JWTClaimsSetAuthenticationManagerResolver`

### `7.5.1`
- make `(Reactive)SpringAddonsOAuth2AuthorizedClientBeans` conditional on `com.c4-soft.springaddons.oidc.client.token-request-params` properties being present
- fix missing `SpringAddons(Reactive)JwtDecoderFactory` default bean

### `7.5.0`
- Create [spring-addons-starter-oidc README](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starter-oidc)
- Replace `AuthoritiesMappingPropertiesResolver` with `OpenidProviderPropertiesResolver`
- `OpenidProviderPropertiesResolver` makes multi-tenancy much simpler to implement, including in "dynamic" scenarios (see [spring-addons-starter-oidc README](https://ch4mpy.github.io/spring-addons/oidc/resource-server/#multi-tenancy))
- Fix names of `(Server)HttpSecurityPostProcessor` (synchronised impl where prefixed with `Server` which it shouldn't and reactive weren't when it should)
  * renamed `HttpSecurityPostProcessor`, `ClientHttpSecurityPostProcessor` and `ResourceServerHttpSecurityPostProcessor` from `reactive` packages to `ReactiveHttpSecurityPostProcessor`, `ClientReactiveHttpSecurityPostProcessor` and `ResourceServerReactiveHttpSecurityPostProcessor`
  * renamed `ServerHttpSecurityPostProcessor`, `ClientHttpSecurityPostProcessor` and `ResourceServerHttpSecurityPostProcessor` from `synchronized` packages to `SynchronizedHttpSecurityPostProcessor`, `ClientSynchronizedHttpSecurityPostProcessor` and `ResourceServerSynchronizedHttpSecurityPostProcessor`

### `7.4.1`
- [gh-183](https://github.com/ch4mpy/spring-addons/issues/183) Allow anonymous CORS preflight requests (`OPTIONS` requests to a path configured with CORS)
- [gh-184](https://github.com/ch4mpy/spring-addons/issues/184) Configuration properties to add parameters to token requests (necessary for instance to add an `audience` when using client-credentials with Auth0)
- Fix Back-Channel Logout activation

### `7.4.0`
- Change arrays for lists in spring-addons properties. Apparently, configuration properties meta-data is better generated for Lists...
- Fix properties documentation issues (`resource-server` instead of `resourceserver`)

### `7.3.7`
- [gh-182](https://github.com/ch4mpy/spring-addons/issues/182)doubled path-prefix by SpringAddonsServerOAuth2AuthorizationRequestResolver

### `7.3.6`
- Add a `com.c4-soft.springaddons.oidc.client.back-channel-logout.enabled` property to opt-in [Spring Security implementation of Back-Channel Logout](https://docs.spring.io/spring-security/reference/reactive/oauth2/login/logout.html#configure-provider-initiated-oidc-logout). `Customizer.withDefaults()` is used unless you provide one as a bean.

### `7.3.5`
- Boot `3.2.2` as transitive dependency

### `7.3.4`
- [gh-178](https://github.com/ch4mpy/spring-addons/issues/178) `authorization-request-params` ignored

### `7.3.3` 
- [gh-176](https://github.com/ch4mpy/spring-addons/issues/176) Exception thrown when `post-logout-redirect-path` is null
- [gh-177](https://github.com/ch4mpy/spring-addons/issues/177) Post-login success & failure URI params and headers on authentication request are ignored in reactive applications

### `7.3.2`
- [gh-174](https://github.com/ch4mpy/spring-addons/issues/174) Fix a regression on request to exchange authorization-code for tokens in servlet applications 

### `7.3.1`
- [gh-173](https://github.com/ch4mpy/spring-addons/issues/173) prevent NPE. Thanks to [@yennor](https://github.com/yennor) for finding the bug and submitting a fix.

### `7.3.0`
- [gh-166](https://github.com/ch4mpy/spring-addons/issues/166)
  * `@WithMockJwtAuth` authentication factory uses the authentication converter in the context or a `JwtAuthenticationConverter` if none is found
  * `@WithMockBearerTokenAuthentication` authentication factory uses the `OpaqueTokenAuthenticationConverter` in the context
- [gh-169](https://github.com/ch4mpy/spring-addons/issues/169) Per request post-login and post-logout URIs. It is now possible to set post-login success / failure URIs as header or request param when initiating `oauth2Login`. This URIs are saved in session and used by the default authentication success / failure handlers. Similarly, when using RP-Initiated Logout, the default logout success handler scans for a post-logout URI in headers and query params to override the default value in properties. The name for these headers, query params and session attributes are exposed by [SpringAddonsOidcClientProperties](https://github.com/ch4mpy/spring-addons/blob/master/spring-addons-starter-oidc/src/main/java/com/c4_soft/springaddons/security/oidc/starter/properties/SpringAddonsOidcClientProperties.java).

### `7.1.16`
- Spring boot `3.2.0` as transient dependency

### `7.1.15`
- [gh-155](https://github.com/ch4mpy/spring-addons/issues/155) Configurable HTTP status for responses to authorization_code flow initiation, authorization-code callback and logout. This makes BFF configuration easier for single page and mobile applications. Default OAuth2 response status (`302 Found`) can be overriden with:
```yaml
com:
  c4-soft:
    springaddons:
      oidc:
        ops:
        client:
          oauth2-redirections:
            pre-authorization-code: FOUND
            post-authorization-code: FOUND
            rp-initiated-logout: ACCEPTED
```
A per-request override can be done by setting `X-RESPONSE-STATUS` header with either a status code or label (for instance, both `201` and `ACCEPTED` are accepted as value).

### `7.1.14`
- update CSRF configuration for SPAs as instructed by spring-security team in https://github.com/spring-projects/spring-security/issues/14125 

### `7.1.13`
- [gh-153](https://github.com/ch4mpy/spring-addons/issues/153) have the default opaque tokens introspector accept `Integer`, `Long`, `Instant` and `Date` as value type for `iat` and `exp` claims

### `7.1.12`
- Spring boot `3.1.5` as transient dependency
- [gh-151](https://github.com/ch4mpy/spring-addons/issues/151) scan application context for `authenticationEntryPoint` and `accessDeniedHandler` to auto-configure resource servers (default returns `401` for unauthorized requests instead of `302 redirect to login`).

### `7.1.9`
- Spring boot `3.1.4` as transient dependency
- [gh-147](https://github.com/ch4mpy/spring-addons/issues/147) prevent addons test security conf to be auto-configured (complicates integration testing with test containers)

### `7.1.8`
- Fix servlet resource server with introspection auto-configuration

### `7.1.7`
- Enable to configure post-login and post-logout host (defaulted to client URI for backward compatibility)

### `7.1.5`
- Spring Boot 3.1.3

### `7.1.4`
- [gh-144](https://github.com/ch4mpy/spring-addons/issues/144) remove useless dependency on spring-session.

### `7.1.1`
- Remove Back-Channel Logout experimental support. Follow the [PR on Spring Security](https://github.com/spring-projects/spring-security/pull/12570) for official support.
- Multi-tenancy support on OAuth2 clients is now optional and disabled by default. Set `com.c4-soft.springaddons.oidc.client.multi-tenancy-enabled=true` to keep it activated.
- [gh-140](https://github.com/ch4mpy/spring-addons/issues/140): use AOP instead of custom authorized-client repositories to support multi-tenancy on OAuth2 clients. That way, any configured authorized-client repository is instrumented (no need to proxy or extend spring-addons one).

### `7.0.8`
- client `SecurityFilterChain` with `LOWEST_PRIORITY - 1` (instead of `HIGHEST_PRIORITY + 1`)
- `WWW_Authenticate` header with `Bearer` value for resource servers unauthorized requests (instead of `Basic`)

### `7.0.7`
- Spring Boot 3.1.2
- force usage of `AntPathRequestMatcher` when defining `permit-all` in servlet implementations because of https://spring.io/security/cve-2023-34035 (Spring `6.1.2`)

### `7.0.6`
- Fix a confusion between user subject and principal name in `SpringAddons(Server)OAuth2AuthorizedClientRepository` which could cause an authorized client not to be found when using another claim than subject as principal name.

### `7.0.3`
- Fix the condition to add a filter inserting CSRF protection cookie to responses

### `7.0.0`
See the [migration guide](https://github.com/ch4mpy/spring-addons/blob/master/7.0.0-migration-guide.md)
- merge all 6 starters into a single one
- reduce test libs count to 2: one with just annotations and another to ease testing of apps using the starter


## `6.x` Branch

### `6.2.3`
- Spring Boot 3.1.3

### `6.2.2`
- force usage of `AntPathRequestMatcher` when defining `permit-all` in servlet implementations because of https://spring.io/security/cve-2023-34035 (Spring `6.1.2`)

### `6.2.1`
- Spring Boot 3.1.2
- Fix a confusion between user subject and principal name in `SpringAddons(Server)OAuth2AuthorizedClientRepository` which could cause an authorized client not to be found when using another claim than subject as principal name.

### `6.2.0`
- remove `OAuth2AuthenticationFactory`: instead, use `Converter<Jwt, ? extends AbstractAuthenticationToken>`, `Converter<Jwt, ? extends Mono<? extends AbstractAuthenticationToken>>`, `OpaqueTokenAuthenticationConverter` or `ReactiveOpaqueTokenAuthenticationConverter`
- create `@WithJwt` to build OAuth2 `Authentication` during tests, using a JSON string or file on the classpath and submitting it to the JWT authentication converter. All samples and tutorials are updated with this new annotation.
- deprecate `@WithMockJwt` and `@OpenId` (use the new `@WithJwt` instead)
- remove the archetypes

### `6.1.16`
- [gh-133](https://github.com/ch4mpy/spring-addons/issues/133) Add a property to auto-configure an `audience` JWT validator (if present, the `aud` claim in the token will be checked to contain the URI provided in the conf)

### `6.1.15`
- [gh-129](https://github.com/ch4mpy/spring-addons/issues/129) Auto-configure (with application properties) additional parameters for authorization-code request. This allows, for instance, to send an `audience` as required by Auth0. Additional parameters are defined for each client registration. In the following sample, `client-registration` `a` and `b` references an existing entries in spring.security.oauth2.client.registration:
```yaml
com:
  c4-soft:
    springaddons:
      security:
        client:
          authorization-request-params:
            client-registration-a:
            - name: audience
              value: demo.c4-soft.com
            client-registration-b:
            - name: kc_idp_hint
              value: google
            - name: machin
              value: chose
```

### `6.1.14`
- [gh-128](https://github.com/ch4mpy/spring-addons/issues/128) add `@ClasspathClaims` to load claims from a JSON file in the classpath (test resources for instance).
```java
@Test
@WithMockJwtAuth(
  authorities = "ROLE_AUTHORIZED_PERSONNEL",
  claims = @OpenIdClaims(
    usernameClaim = "$['https://c4-soft.com/user']['name']",
    jsonFile = @ClasspathClaims("ch4mp.json")))
void givenUserIsAuthenticatedWithJsonClaims_whenGetClaims_thenOk() throws Exception {
  api.get("/greet").andExpect(status().isOk()).andExpect(content().string("Hello Ch4mp! You are granted with [ROLE_AUTHORIZED_PERSONNEL]."));
}
```
- [gh-127](https://github.com/ch4mpy/spring-addons/issues/127) add a `json` property to @OpenIdClaims to define all claims with a JSON string
```java
@WithMockJwtAuth(
authorities = { "ROLE_AUTHORIZED_PERSONNEL" },
claims = @OpenIdClaims(
  usernameClaim = "$['https://c4-soft.com/user']['name']",
  json = """
{
  "https://c4-soft.com/user": {
    "name": "Ch4mp",
    "email": "ch4mp@c4-soft.com"
  },
  "aud": "https://localhost:7082"
}"""))
```

### `6.1.13`
- [gh-125](https://github.com/ch4mpy/spring-addons/issues/125) Split claims used as `GrantedAuthority` source on comma and space (for instance, `scope` claim is usually a single string with comma separated scopes).

### `6.1.12`
- [gh-122](https://github.com/ch4mpy/spring-addons/issues/122) Support for parametrized OAuth2 Authentications in `@ParameterizedTest`. In the following sample, **mind the `@JwtAuthenticationSource`** (decoring test) **and `@ParameterizedJwtAuth`** (decoring test method parameter). The first annotation defines the different authentication instances, the second inserts the one for the current test in the security context and provides it as test method parameter:
```java
@ParameterizedTest
@JwtAuthenticationSource({ @WithMockJwtAuth("NICE"), @WithMockJwtAuth("VERY_NICE") })
void givenUserIsGrantedWithAnyNiceAuthority_whenGetRestricted_thenOk(@ParameterizedJwtAuth JwtAuthenticationToken auth) throws Exception {
	api.perform(get("/restricted"))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.body").value("You are so nice!"));
}
```
  The above will run two distinct tests in  sequence, one with each of the provided `@WithMockJwtAuth`. Same for:
  * `@WithMockBearerTokenAuthentication` with `@BearerAuthenticationSource` and `@ParameterizedBearerAuth`
  * `@OpenId` with `@OpenIdAuthenticationSource` and `@ParameterizedOpenId`
  * `@WithOAuth2Login` with `@OAuth2LoginAuthenticationSource` and `@ParameterizedOAuth2Login`
  * `@WithOidcLogin` with `@OidcLoginAuthenticationSource` and `@ParameterizedOidcLogin`

### `6.1.11`
- Spring Boot 3.1.0

### `6.1.10`
- Spring Boot 3.0.7

### `6.1.9`
- [gh-112](https://github.com/ch4mpy/spring-addons/issues/112) fix CSRF token exposed to Javascript in servlets applications. Thanks to @giovannicandido for spotting and fixing this.

### `6.1.8`
- Spring Boot 3.0.6

### `6.1.7`
- create `ServletConfigurationSupport` and `ReactiveConfigurationSupport` in `spring-addons-{webmvc|webflux}-core` to remove code duplication from starters

### `6.1.5`
- add new helpers to type private claims in test annotations for `Double`, `URIs`, `URLs` and `Date`
- add 1 level of nested claims to `@Claims`, the test annotation to define private claims in OAuth2 test annotations. It is not possible to describe recursive structures with annotation (annotation with a node of the same type as itself), which is an issue to describe a JSON document. To configure further nested claims, it is still possible to use `@JsonObjectClaim` with serialized JSON strings. Sample usage with all possible types of claims (hopefully, it will never be necessary to configure as many claims in a single test):
```java
@WithMockJwtAuth(authorities = "ROLE_AUTHORIZED_PERSONNEL", claims = @OpenIdClaims(sub = "Ch4mpy", otherClaims = @Claims(
        intClaims = { @IntClaim(name = "int1", value = 42), @IntClaim(name = "int2", value = 51) },
        longClaims = { @LongClaim(name = "long1", value = 42), @LongClaim(name = "long2", value = 51) },
        doubleClaims = { @DoubleClaim(name = "double1", value = 4.2), @DoubleClaim(name = "double2", value = 5.1) },
        stringClaims = { @StringClaim(name = "str1", value = "String 1"), @StringClaim(name = "str2", value = "String 2") },
        uriClaims = { @StringClaim(name = "uri1", value = "https://localhost:8080/greet"), @StringClaim(name = "uri2", value = "https://localhost:4200/home#greet") },
        urlClaims = { @StringClaim(name = "url1", value = "https://localhost:8080/greet"), @StringClaim(name = "url2", value = "https://localhost:4200/home") },
        epochSecondClaims = { @IntClaim(name = "epoch1", value = 1670978400), @IntClaim(name = "epoch2", value = 1680648172)},
        dateClaims = { @StringClaim(name = "date1", value = "2022-12-14T00:40:00.000+00:00"), @StringClaim(name = "date1", value = "2023-04-04T00:42:00.000+00:00") },
        stringArrayClaims = { @StringArrayClaim(name = "strArr1", value = { "a", "b", "c" }), @StringArrayClaim(name = "strArr2", value = { "D", "E", "F" }) },
        jsonObjectClaims = { @JsonObjectClaim(name = "obj1", value = obj1), @JsonObjectClaim(name = "obj2", value = obj2)},
        jsonObjectArrayClaims = @JsonObjectArrayClaim(name = "objArr1", value = { obj3, obj4}),
        nestedClaims = { @NestedClaims(
                name = "https://c4-soft.com/user",
                intClaims = { @IntClaim(name = "nested_int1", value = 42), @IntClaim(name = "nested_int2", value = 51) },
                longClaims = { @LongClaim(name = "nested_long1", value = 42), @LongClaim(name = "nested_long2", value = 51) },
                doubleClaims = { @DoubleClaim(name = "nested_double1", value = 4.2), @DoubleClaim(name = "nested_double2", value = 5.1) },
                stringClaims = { @StringClaim(name = "nested_str1", value = "String 1"), @StringClaim(name = "nested_str2", value = "String 2") },
                uriClaims = { @StringClaim(name = "nested_uri1", value = "https://localhost:8080/greet"), @StringClaim(name = "nested_uri2", value = "https://localhost:4200/home#greet") },
                urlClaims = { @StringClaim(name = "nested_url1", value = "https://localhost:8080/greet"), @StringClaim(name = "nested_url2", value = "https://localhost:4200/home") },
                epochSecondClaims = { @IntClaim(name = "nested_epoch1", value = 1670978400), @IntClaim(name = "nested_epoch2", value = 1680648172)},
                dateClaims = { @StringClaim(name = "nested_date1", value = "2022-12-14T00:40:00.000+00:00"), @StringClaim(name = "nested_date1", value = "2023-04-04T00:42:00.000+00:00") },
                stringArrayClaims = { @StringArrayClaim(name = "nested_strArr1", value = { "a", "b", "c" }), @StringArrayClaim(name = "nested_strArr2", value = { "D", "E", "F" }) },
                jsonObjectClaims = { @JsonObjectClaim(name = "nested_obj1", value = obj1), @JsonObjectClaim(name = "nested_obj2", value = obj2)},
                jsonObjectArrayClaims = @JsonObjectArrayClaim(name = "nested_objArr1", value = { obj3, obj4}))})))
```

### `6.1.4`
- gh-106: Properties to disable spring-addons security filter-chain auto-configuration:
  * for clients: empty path-matchers array or `com.c4-soft.springaddons.security.client.enabled=false`
  * for resource servers: `com.c4-soft.springaddons.security.enabled=false`

### `6.1.3`
- fix CSRF protection configuration (apply https://docs.spring.io/spring-security/reference/5.8/migration/servlet/exploits.html#_i_am_using_a_single_page_application_with_cookiecsrftokenrepository and https://docs.spring.io/spring-security/reference/5.8/migration/reactive.html#_i_am_using_angularjs_or_another_javascript_framework)
- rework the Javadoc and README of all 6 OAuth2 starters
- introduce a Back-Channel Logout client implementation to both client starters
- rework BFF and resource server & client tutorials with spring-addons client starters

### `6.1.2`
- boot 3.0.4
- add a BFF tutorial

### `6.1.1`
- add [spring-addons-webmvc-client](https://github.com/ch4mpy/spring-addons/tree/master/webmvc/spring-addons-webmvc-client)
- add [spring-addons-webflux-client](https://github.com/ch4mpy/spring-addons/tree/master/webflux/spring-addons-webflux-client)
- in both client starters, add a logout handler for OP with RP-Initiated logout implementations which do not comply with OIDC standard. This handler is configurable from properties (logout end-point and post-logout URIs). See [`resource-server_with_ui` tutorial](https://github.com/ch4mpy/spring-addons/tree/master/samples/tutorials/resource-server_with_ui) for details.

### `6.1.0`
- **breaking change in properties:** authorities mapping is now configured per claim JSON path (instead of per issuer). This enables to use different prefix (and case) for different claims (for instance `SCOPE_` for `scope` claim and `ROLE_` for `realm_access.roles` one). As a consequence, `com.c4-soft.springaddons.security.issuers[].authorities.claims[]` is replaced with `com.c4-soft.springaddons.security.issuers[].authorities[].path`.Also, `prefix` as well as `case` are put at the same level as (JSON) `path`.

Sample migration with YAML:
```yml
com:
  c4-soft:
    springaddons:
      security:
        issuers:
        - location: ${keycloak-issuer}
          username-claim: preferred_username
          authorities:
            prefix: ROLE_
            claims:
            - realm_access.roles
            - resource_access.client1.roles
```
Becomes:
```yml
com:
  c4-soft:
    springaddons:
      security:
        issuers:
        - location: ${keycloak-issuer}
          username-claim: $.preferred_username
          authorities:
          - path: $.realm_access.roles
            prefix: ROLE_
          - path: $.resource_access.client1.roles
            prefix: ROLE_
```
- "pseudo" JSON path for username and authorities claims is now actual JSON path. This means that `$.resource_access.*.roles` will be successfully accepted. Thanks to JSON path syntax, this is not a breaking change (`$.resource_access.client1.roles` and `resource_access.client1.roles` are interpreted the same)
- bump to Spring Boot 3.0.3

### `6.0.16`
- Add a `username-clame` configuration property to define, per issuer, from which claim of the access token should be retrieved the username (what is returned by `Authentication::getName`). Default is subject for backward compatibility

### `6.0.15`
- [gh-100](https://github.com/ch4mpy/spring-addons/issues/100) prevent a NPE in reactive resource-server using JWT spring-addons starter when the issuer in an access token is not listed in conf. All credits go to [lArtiquel](https://github.com/lArtiquel) who spotted the bug and submitted the fix.

### `6.0.13`
- create `ServerHttpRequestSupport` and `HttpServletRequestSupport` to help statically access to the request in current context (usage in authentication converters for instance

### `6.0.12`
- add `@WithOAuth2Login` and `@WithOidcLogin` to populate test security-context with an `OAuth2AuthenticationToken` instance (with respectively `DefaultOAuth2User` and `DefaultOidcUser` as principal)
- bump to spring-boot `3.0.2`
- default authorities collection in tests annotations, `MockMvc` post-processors and `WebTestClient` mutators is set to empty array (instead of `{ "ROLE_USER" }`)

### `6.0.11`
- [gh-86](https://github.com/ch4mpy/spring-addons/issues/86) `OAuthentication::setDetails` [should not throw](https://github.com/spring-projects/spring-security/issues/11822) until spring-security 6.1 is released
- [gh-87](https://github.com/ch4mpy/spring-addons/issues/87) spring-addons JWT starters should start even if `spring.security.oauth2.resourceserver.jwt.issuer-uri` is set in configuration properties

### `6.0.10`
- [gh-83](https://github.com/ch4mpy/spring-addons/issues/83) do not force traffic to http when SSL is not enabled (just force https when SSL is enabled)

### `6.0.9`
- Make OAuthentication immutable

### `6.0.7`
- release with spring-boot 3.0.0 GA as transitive dependency

### `6.0.1`
- [samples](https://github.com/ch4mpy/spring-addons/tree/master/samples) for all combinations of:
  * webmvc / webflux
  * JWT decoder / access token introspection
  * `OAuthentication<OpenidClaimSet>` / Spring default `Authentication` implementation (`JwtAuthenticationToken` for JWT decoder or `BearerTokenAuthentication` for token introspection)
- minor fixes (@WithMockAuthentication and reactive + introspection starter)

### `6.0.0`
- Switch to spring-boot 3 (and spring-security 6)
- Stop supporting the [very deprecated Keycloak libs for spring](https://github.com/keycloak/keycloak/discussions/10187)

## `5.x` branch
This branch is not maintained anymore. Only versions compatible with Spring 6.1.x (Boot 3.1.x) and JDK >= 17 are maintained.

### `5.4.2`
- [gh-100](https://github.com/ch4mpy/spring-addons/issues/100) prevent a NPE in reactive resource-server using JWT spring-addons starter when the issuer in an access token is not listed in conf. All credits go to [lArtiquel](https://github.com/lArtiquel) who spotted the bug and submitted the fix.

### `5.4.0`
- Use a single bean name for
  * `ServletSecurityBeans` and `ReactiveSecurityBeans`: AddonsSecurityBeans
  * `@AutoConfigureAddonsSecurity{Webmvc|Weblux}{Jwt|Introspecting}`: `@AutoConfigureAddonsSecurity`
- Add `@AutoConfigureAddonsWebSecurity` to do the same as existing `@AutoConfigureAddonsSecurity` which now loads authorities converter only (useful to unit-test @Components that are not @Controller).
- More options for CSRF configuration (enum property instead of a boolean) and CSRF disabled by default when session-management is state-less.
- Compatibility with JDK 1.8 and spring-boot 2.6 (get version 6.x for spring-boot 3 and JDK 17)
- webflux dependencies cleanup (were pulling some servlet dependencies)
- All samples now demo @Service and @Repository unit-tests in addition to @Controller ones.

### `5.3.0`
Use `JwtAuthenticationToken` or `BearerAuthenticationToken` by default in  resource-server starters. For some reason, `OAuthentication<OpenidClaimSet>` frightens rookies.
- make `OAuth2AuthenticationFactory` `@Bean` optional.
- remove `OAuth2ClaimsConverter` (interface definition and @ConditionalOnMissingBean)
- remove the recently added `oauth2-authentication-factory-enabled` property (instead, evaluate if an `OAuth2AuthenticationFactory` bean was provided)

### `5.2.2`
- resource-server starter main beans (`Security(Web)FilterChain`) are no-longer "conditional on missing": if you dan't want it, don't pull starter lib.
- add `oauth2-authentication-factory-enabled` flag to easily fall-back to Spring default OAuth2 `Authentication` implementations (`JwtAuthenticationToken` and `BearerTokenAuthentication` for resource-servers with respectively JWT decoder or opaque token introspection)

### `5.1.3`
- keycloak 19
- release with JDK 17 and boot 2.7.2
- release with JDK 1.8 and boot 2.6.10

### `5.1.0`
- Support token introspection for resource-servers.
- Rename `spring-addons-*-jwt-resource-server-test` to `spring-addons-*-test` as it apply for both JWT and introspection

### `5.0.0`
Rename modules to:
- have all module names start with `spring-addons` prefix, then intermediate module if any (`archetypes`, `samples`, `starters`, `webmvc` or `webflux`) and last what leaf module aims at
- better reflect what it does

For instance, `spring-security-oauth2-webmvc-addons` only applies to resource-servers secured with JWTs (not to opaque tokens) -> renamed to `spring-addons-webmvc-jwt-resource-server`

Rename `com.c4-soft.springaddons.security.token-issuers` configuration properties to `com.c4-soft.springaddons.security.issuers` for the same reason: only accepts JWT token issuers (and not opaque token issuers with introspection end-point for instance)

### `4.5.0`
CSRF enabled by default, using `CookieCsrfTokenRepository` if session management is "stateless".

### `4.4.4`
[gh-53 GenericMethodSecurityExpressionHandler should accept expression root suppliers for many authentication type](https://github.com/ch4mpy/spring-addons/issues/53)

### `4.4.2`
add [reCAPTCHA validation spring-boot starter](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-starters-recaptcha)

### `4.4.1`
rename `@WithMockOidcAuth` to shorter and more expressive `@OpenId`: it populates test security context with an OAuth2 `Àuthentication` containing an OpenID claim-set

### `4.4.0`
- rename `OpenidClaimSet` to `OpenidClaimSet`: more expressive as this class contains OpenID token claims only
- rename `OAuthentication` to `OAuthentication`: it has no more adherence to OpenID (just specific to authentication with encoded claims in a bearer string)

### `4.3.2`
Slight properties rework. Now, to configure issuers and authorities mapping:

```properties
# should be set to where your authorization-server is
com.c4-soft.springaddons.security.issuers[0].location=https://localhost:8443/realms/master

# should be configured with a list of private-claims this authorization-server puts user roles into
# below is default Keycloak conf for a `spring-addons` client with client roles mapper enabled
com.c4-soft.springaddons.security.issuers[0].authorities.claims=realm_access.roles,resource_access.spring-addons-public.roles,resource_access.spring-addons-confidential.roles

# use IDE auto-completion or see SpringAddonsSecurityProperties javadoc for complete configuration properties list
```
where `caze` is one of `unchanged`, `upper` or `lower`

### `4.3.0`
- [gh-50](https://github.com/ch4mpy/spring-addons/issues/50): One entry per authorization-server for authorities mapping (see samples `application.properties` files for new configuration structure).
- [gh-51](https://github.com/ch4mpy/spring-addons/issues/51): Group archetypes, webmvc and webflux modules.

### `4.2.1`
- [gh-49](https://github.com/ch4mpy/spring-addons/issues/49): Samples in dedicated modules. All samples are moved from libs tests to [`samples`](https://github.com/ch4mpy/spring-addons/tree/master/samples) module, with one sub-module per sample.

### `4.2.0`
Cleanup and prepare for spring-boot 3:
- [gh-46](https://github.com/ch4mpy/spring-addons/issues/46): split webmvc & webflux content from `spring-addons-oauth2` 
- [gh-47](https://github.com/ch4mpy/spring-addons/issues/47): provide `SecurityFilterChain` bean instead of extending `WebSecurityConfigurerAdapter`
- [gh-48](https://github.com/ch4mpy/spring-addons/issues/48): make use of spring-boot `@AutoConfiguration`

### `4.1.5`
- Replace multiple JWT issuers JwtDecoder (from 4.1.4) with `AuthenticationManagerResolver` @Beans 

### `4.1.4`
- JwtDecoder for configuring multiple JWT issuers (single resource server accepting IDs from two or more authorization-servers)

### `4.1.3`
- finer configuration control with `SpringAddonsSecurityProperties`

### `4.0.0`
- move keycloak related code to `spring-addons-keycloak`

### `3.2.0`
- Master branch back to single JDK: 17
- Create `jdk1.8` and `jdk11` branches

### `3.1.16`
- Add [spring-addons-archetypes-webmvc-multimodule](https://github.com/ch4mpy/spring-addons/blob/master/spring-addons-archetypes-webmvc-multimodule) to boostrap native-ready Spring REST API with webmvc, JPA, OpenAPI and OpenID security.

### `3.1.13`
- Add a [sample](https://github.com/ch4mpy/spring-addons/blob/master/custom-oidc-authentication-impl.MD) with `OpenidClaimSet` specialisation (parse private claims in addition to authorities).

### `3.1.12`
- Improve `OidcReactiveApiSecurityConfig` and `OidcServletApiSecurityConfig` usability: ease security beans replacement (including authorities and authentication converter for use cases where OAuthentication is not enough)

### `3.1.11`
- Rename `SecurityProperties` to less conflicting `SpringAddonsSecurityProperties`

### `3.1.10`
- Turn `AbstractOidc...ApiSecurityConfig` into `Oidc...ApiSecurityConfig` with default authorities mapper being keycloak or Auth0 depending on `com.c4-soft.springaddons.security.keycloak.client-id` being set or not
- More CORS and authorities mapping configuration in `SecurityProperties`

### `3.1.8`
- Fix missing JTI claim mapping from `@OpenIdClaims` ([gh-35](https://github.com/ch4mpy/spring-addons/issues/35)).

### `3.1.7`
- Add `AbstractOidcReactiveApiSecurityConfig` to `spring-addons-oauth2`. It provides with reasonable default WebSecurityConfig for a reactive (weblux) based API secured with OAuthentication.

### `3.1.6`
- Add `AbstractOidcServletApiSecurityConfig` to `spring-addons-oauth2`. It provides with reasonable default WebSecurityConfig for a servlet based API secured with OAuthentication.

### `3.1.4`
- lombok with provided scope ([gh-31](https://github.com/ch4mpy/spring-addons/issues/31))

### `3.1.3`
- spring-boot 2.6.1
- release with JDK version (compilation and runtime target)

### `3.1.0`
- spring-boot 2.6

### `3.0.0`
- in OAuth2 related test annotations all claims are now grouped under a single `claims = @OpenIdClaims(...)`
- `@WithMockJwtAuth` in addition to `@WithMockKeycloakAuth` and `@WithMockOidcAuth`
- some code cleanup, quite a bunch of code removed and some renaming (including breaking changes, reason for new major version)

### `2.6.6`
- import spring-boot 2.5.5 BOM (instead of inheriting 2.5.4 POM)

### `2.6.5`
- Downgrade Java compatibility to 1.8

### `2.6.1`
- spring-boot 2.5.4

### `2.6.0`
- replace `KeycloakOidcIdAuthenticationConverter` with `SynchronizedJwt2OidcIdAuthenticationConverter` and complement it with `ReactiveJwt2OidcIdAuthenticationConverter`
- remove references to Keycloak from `spring-addons-oauth2` (implementations where mostly useless)

### `2.5.4`
- bump Keycloak BOM to 14.0.0

### `2.5.3`
- bump spring-boot to 2.5

### `2.5.1`
- introduce `@JsonObjectClaim` and `@JsonArrayClaim` to configure complex private claims. Sample: `@WithMockKeycloakAuth(otherClaims = @ClaimSet(jsonObjectClaims = @JsonObjectClaim(name = "foo", value = "{\"bar\":\"bad\", \"nested\":{\"deep\":\"her\"}, \"arr\":[1,2,3]}")))` or `@WithMockOidcId(privateClaims = @JsonObjectClaim(name = "foo", value = "{\"bar\":\"bad\", \"nested\":{\"deep\":\"her\"}, \"arr\":[1,2,3]}"))`

### `2.4.1`
- [issue #14](https://github.com/ch4mpy/spring-addons/issues/14) added jti and nbf (from JWT spec) to @IdTokenClaims (an ID token is a JWT)
- [issue #14](https://github.com/ch4mpy/spring-addons/issues/14) added session_state to @IdTokenClaims as per https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions
- [issue #14](https://github.com/ch4mpy/spring-addons/issues/14) rename `privateClaims` to `otherClaims` in `@WithMockKeycloakAuth`
- [issue #15](https://github.com/ch4mpy/spring-addons/issues/15) `GrantedAuthoritiesMapper` is now optional in test config. Defaulted to `NullAuthoritiesMapper`

### `2.4.0`
- rename `ServletKeycloakAuthUnitTestingSupport::keycloakAuthenticationToken()` to `authentication()` to improve API fluidity (`api.with(keycloak.authentication()).get(...)`)

### `2.3.0`
- implementation closer to [open ID specs](https://openid.net/specs/openid-connect-core-1_0.html): split claims into `@IdTokenClaims` and `@OidcStandardClaims`
- re-use OIDC ID annotations into `@WithMockKeycloakAuth`

### `2.2.0`
- `OidcId::getName()` returns `subject` claim instead of `preferred_username`
- replace `name` with `subject` in `@WithMockOidcId`
- replace `name` from `@WithMockKeycloakAuth` with `preferedUsername` in `@WithAccessToken`
- support for private claims in `@WithMockOidcId` and `@WithMockKeycloakAuth` (claims with values of type `int`, `long`, `String` and `String[]` only)
- add missing subject claim in Keycloak access and ID tokens
- compose `@WithAccessToken` with `@WithKeycloakIDToken` instead of repeating properties (`AccessToken` extends `IDToken`)
- add advanced `@WithMockKeycloakAuth` sample usage in [`spring-addons-oauth2-test` README](https://github.com/ch4mpy/spring-addons/tree/master/spring-addons-oauth2-test)

### `2.1.0`
- fix Keycloak typo (was wrongly spelled Keycloack at many places)
- add samples with authorities retrieved from a DB instead of the JWT for both OAuthentication and JwtAuthenticationToken
- add sample involving `keycloak-spring-boot-starter` and `keycloak-spring-security-adapter`

### `2.0.0`
This release is still focused on unit-testing Spring OAuth2 applications

- `@WithMockAuthentication` annotation along with `mockAuthentication()` servlet (webmvc) and reactive (webflux) flow APIs. You choose the `Authentication` type, the framework feeds the security context with a Mockito mock. This is dead simple but should cover 99% of test cases. I wonder why I didn't think of it sooner...
- Focus solely on adding to Spring `Authentication` implementations and tests tooling (no more alternatives, with an exception for `OidcId` which overlaps Spring's `OidcIdToken`)
- Split `webmvc` (servlets) and `webflux` (reactive) code in distinct libs to ease dependency management
- Re-shuffle packages and jars (less code, less jars, more expressive package names)
- WIP: Extensives samples and tests. Samples are boot apps under `src/test` to keep jars small
- Use Keycloak as authorisation-server for all resource-server samples, each of which configuring a specific `Authentication` impl

Note that I chose Keycloak because it's a feature rich, easy to setup authorisation-server.
It should not be much of an effort to migrate sample resource-servers to another one, with an exception to those using `KeycloakAuthenticationToken` as authentication impl, of course.
