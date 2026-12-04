package edu.kit.aifb.solid.wac.example;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.DatasetFactory;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFDataMgr;

import edu.kit.aifb.solid.wac.AccessPrivileges;
import edu.kit.aifb.solid.wac.AuthorizationEvaluator;
import edu.kit.aifb.solid.wac.conditions.client.ClientConditionEvaluator;
import edu.kit.aifb.solid.wac.WacMapping;

/**
 * Example usage
 */
public class App {

    /**
     * Check the rules! If webid == null, then the request is assumed to be
     * unauthenticated. If webid != null, then the request is assumed to be
     * authenticated.
     *
     * @param resource                 the target of the HTTP request of an agent
     * @param method                   the HTTP action to be executed on the target
     *                                 resource
     * @param body                     for PATCH the body should always be provided
     * @param webid                    if != null, it is assumed to be authenticated
     * @param requestContextAttributes optional condition attributes (e.g.
     *                                 acl:client)
     * @param envResourceMap           application environment resource map
     * @param envResourceAclMap        application environment resource to
     *                                 corresponding ACL map
     * @return {@code true} if the request is authorized, {@code false} otherwise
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

    public static boolean checkAccessControl(String resource,
            String method,
            String body,
            String webid,
            Map<String, Dataset> envResourceMap,
            WacMapping envResourceAclMap) {
        return checkAccessControl(
                resource, method, body, webid, Collections.emptyMap(), envResourceMap, envResourceAclMap);
    }

    /**
     * Example usage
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
        dataset.getDefaultModel().write(System.out, "TTL");

        // Register existing resource and its ACL
        envResourceMap.put(resource, DatasetFactory.create());
        envResourceMap.put(acl, dataset);

        // mock an HTTP request
        String webid = "http://example.org/webid";
        String clientId = "http://example.org/app#id";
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
                ClientConditionEvaluator.CLIENT_ID, clientId);

        // check WAC rules & WAC-Allow
        AuthorizationEvaluator evaluator = new AuthorizationEvaluator(
                envResourceMap,
                envResourceAclMap,
                List.of(new ClientConditionEvaluator()));

        boolean authorized = evaluator.isAuthorized(resource, method, body, webid, requestAttributes);
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(resource, webid, requestAttributes);

        System.out.println("\nSupported conditions: " + evaluator.getSupportedConditionTypes());
        System.out.println("Access granted (trusted client)? " + (authorized ? "Yes." : "No."));
        System.out.println("WAC-Allow: " + privileges.toWacAllowHeader());

        // same request from an untrusted client
        Map<String, String> otherClientAttributes = Map.of(
                ClientConditionEvaluator.CLIENT_ID, "http://example.org/other-app#id");
        boolean authorizedOther = evaluator.isAuthorized(resource, method, body, webid, otherClientAttributes);
        AccessPrivileges privilegesOther = evaluator.evaluateAccessPrivileges(resource, webid, otherClientAttributes);

        System.out.println("Access granted (other client)? " + (authorizedOther ? "Yes." : "No."));
        System.out.println("WAC-Allow (other client): " + privilegesOther.toWacAllowHeader());

        System.exit(0);
    }
}

/**
 * ! IMPLEMENTATION DEPENDENT mapping of resource and .acl
 *
 * Retrieves the {@code .acl} for a resource derived by convention:
 * resource.acl. Override this if you want to look up such mapping from a
 * database.
 */
class ResourceAclMap implements WacMapping {

    static final String ACL_SUFFIX = ".acl";

    @Override
    public String getAcl(String resource) {
        String res = resource.split("#")[0];
        return res.endsWith(ACL_SUFFIX) ? res : res + ACL_SUFFIX;
    }

    @Override
    public String getResource(String acl) {
        String res = acl.split("#")[0];
        return res.endsWith(ACL_SUFFIX) ? res.substring(0, res.length() - ACL_SUFFIX.length()) : res;
    }
}