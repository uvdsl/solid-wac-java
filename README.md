# Solid Web Access Control

This library implements checking Web Access Control rules in plain Java, (... _sips coffee_ ...).

Software using this code needs to

- define the bi-directional mapping between a `resource` and its corresponding `.acl` using the interface [WacMapping](src/main/java/edu/kit/aifb/solid/wac/WacMapping.java)
- provide a map between a `resource` URI string and its corresponding RDF dataset as a `Map<String, Dataset>`.

Why is the `resource.acl` mapping bi-directional? Why can't we use one `.acl` to rule them all?
`acl:Control` allows modification of access control rules which apply to the same resource (`acl:accessTo` / `acl:default`) as the control rule.
Allowing multiple rules with different targets, i.e. allowing one `.acl` to be authoritative for multiple target resources, makes enforcing the control right unnecessarily complicated: You can't allow HTTP PUT or DELETE if there exist rules for other resources, and you have to do in-depth checks of HTTP PATCH to not modify rules for other resources.

You _can_ do this. But I chose not to.

For `.acl` checking using the (resource - RDF dataset) map, we check if the `.acl` dataset is present in the map (otherwise we walk up the parent containers for inherited `acl:default` rules).
We assume that the triples describing access control rules are placed in the default graph.
We also use this map to check whether a target resource or its parent containers already exist (for `PUT`/`PATCH` creation checks) and to look up `vcard:Group` documents.

Want to check `WAC-Allow`? `evaluateAccessPrivileges(...)` gives you an `AccessPrivileges` object with `.toWacAllowHeader()`.
Want WAC 1.1 `acl:condition` checks? Pass your `ConditionEvaluator`s (e.g. `ClientConditionEvaluator`) to `AuthorizationEvaluator`; anything not registered is ignored, and `getSupportedConditionTypes()` tells you what to advertise in `Link` headers.
Note that `acl:origin` is not implemented.

## [Example](src/main/java/edu/kit/aifb/solid/wac/example/) usage:

```java
    /**
     * Check the rules! If webid == null, then the request is assumed to be
     * unauthenticated. If webid != null, then the request is assumed to be
     * authenticated.
     *
     * @param resource                 the target of the HTTP request of an agent
     * @param method                   the HTTP action to be executed on the target resource
     * @param body                     for PATCH the body should always be provided
     * @param webid                    if != null, it is assumed to be authenticated
     * @param requestContextAttributes optional condition attributes (e.g. acl:client)
     * @param envResourceMap           application environment resource map
     * @param envResourceAclMap        application environment resource to corresponding aclRDF map
     * @return {@code true} if access is granted, {@code false} otherwise
     */
    public static boolean checkAccessControl(String resource,
                                             String method,
                                             String body,
                                             String webid,
                                             Map<String, String> requestContextAttributes,
                                             Map<String, Dataset> envResourceMap,
                                             WacMapping envResourceAclMap) {
        AuthorizationEvaluator evaluator = new AuthorizationEvaluator(
                envResourceMap,
                envResourceAclMap,
                List.of(new ClientConditionEvaluator()));
        return evaluator.isAuthorized(resource, method, body, webid, requestContextAttributes);
    }
```

By the way, WAC does not really define behaviour for the HTTP method OPTIONS.
OPTIONS is common for CORS pre-flight requests.
Be sure to handle OPTIONS manually.
Otherwise you may keep wondering why your code does not work.

Want to run an example directly? Maybe something like:

```java
    /**
     * example usage
     *
     * @param args
     */
    public static void main(String[] args) {
        // mock application environment
        WacMapping envResourceAclMap = new ResourceAclMap(); // ! IMPLEMENTATION DEPENDENT
        Map<String, Dataset> envResourceMap = new HashMap<>(); // ! IMPLEMENTATION DEPENDENT
        String resource = "http://localhost:8080/marmotta/ldp/test";
        String acl = envResourceAclMap.getAcl(resource);
        System.out.println("ACL: " + acl);
        String someAcl = """
                @prefix acl: <http://www.w3.org/ns/auth/acl#>.
                <#testAgentAccess> a acl:Authorization;
                    acl:agent <http://example.org/webid>;
                    acl:accessTo <test>;
                    acl:mode acl:Write;
                    acl:condition [
                        a acl:ClientCondition;
                        acl:client <http://example.org/app#id>
                    ].
                """;
        // Create an RDF dataset by parsing the Turtle data
        Dataset dataset = DatasetFactory.create();
        Model aclRDF = dataset.getDefaultModel();
        InputStream stream = new ByteArrayInputStream(someAcl.getBytes(StandardCharsets.UTF_8));
        RDFDataMgr.read(aclRDF, stream, acl, Lang.TTL);
        // Access the dataset
        System.out.println("RDF Dataset:");
        dataset.getDefaultModel().write(System.out, "TTL"); // Example: Turtle format
        envResourceMap.put(resource, DatasetFactory.create());
        envResourceMap.put(acl, dataset);
        // mock an HTTP request
        String webid = "http://example.org/webid";
        String method = "PATCH";
        String body = """
                @prefix solid: <http://www.w3.org/ns/solid/terms#>.
                @prefix ex: <http://www.example.org/terms#>.

                _:rename a solid:InsertDeletePatch;
                  solid:where   { ?person ex:familyName "Garcia". };
                  solid:inserts { ?person ex:givenName "Alex". };
                  solid:deletes { ?person ex:givenName "Claudia". }.
                """;
        Map<String, String> requestAttributes = Map.of(
                ClientConditionEvaluator.CLIENT_ID, "http://example.org/app#id");
        // check WAC rules
        AuthorizationEvaluator evaluator = new AuthorizationEvaluator(
                envResourceMap,
                envResourceAclMap,
                List.of(new ClientConditionEvaluator()));
        boolean authorized = evaluator.isAuthorized(resource, method, body, webid, requestAttributes);
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(resource, webid, requestAttributes);
        // result
        System.out.println("\nAccess granted? " + (authorized ? "Yes." : "No."));
        System.out.println("WAC-Allow: " + privileges.toWacAllowHeader());
        // same request from an untrusted client
        Map<String, String> otherClientAttributes = Map.of(
                ClientConditionEvaluator.CLIENT_ID, "http://example.org/other-app#id");
        boolean authorizedOther = evaluator.isAuthorized(resource, method, body, webid, otherClientAttributes);
        AccessPrivileges privilegesOther = evaluator.evaluateAccessPrivileges(resource, webid, otherClientAttributes);
        System.out.println("Access granted (other client)? " + (authorizedOther ? "Yes." : "No."));
        System.out.println("WAC-Allow (other client): " + privilegesOther.toWacAllowHeader());
        // happy hacking
        System.exit(0);
    }
```

Sure, after cloning this repository, with Maven:

```
mvn package
mvn exec:java
```

## Tests?

Sure, after cloning this repository, with Maven:

```
mvn package
```

Then, find the test coverage report at `target/site/jacoco/index.html`.

## Dependencies

We rely on [Apache Jena](https://mvnrepository.com/artifact/org.apache.jena/jena-core) for handling the RDF.
