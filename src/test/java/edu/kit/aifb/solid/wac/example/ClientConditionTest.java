package edu.kit.aifb.solid.wac.example;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.DatasetFactory;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFDataMgr;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import org.junit.BeforeClass;
import org.junit.Test;

import edu.kit.aifb.solid.wac.AccessMode;
import edu.kit.aifb.solid.wac.AccessPrivileges;
import edu.kit.aifb.solid.wac.AuthorizationEvaluator;
import edu.kit.aifb.solid.wac.WacMapping;
import edu.kit.aifb.solid.wac.conditions.client.ClientConditionEvaluator;

/**
 * Tests for acl:ClientCondition evaluation, discovery, conjunctive semantics,
 * unknown condition handling, and CRUD/inheritance/WAC-Allow integration.
 */
public class ClientConditionTest {

    private static final String GET = "GET";
    private static final String PUT = "PUT";
    private static final String PATCH = "PATCH";
    private static final String DELETE = "DELETE";

    private static final String ACL_CLIENT_CONDITION =
            "http://www.w3.org/ns/auth/acl#ClientCondition";

    private static final Pattern WAC_ALLOW_PARAM =
            Pattern.compile("([A-Za-z]+)\\s*=\\s*\"([^\"]*)\"");

    private static String address;
    private static String webid;
    private static String otherWebid;

    private static String clientA;
    private static String clientB;
    private static String clientC;
    private static String clientGroup;

    // Single-condition fixtures
    private static String singleClientRes;
    private static String multiClientRes;
    private static String namedNodeCondRes;
    private static String clientGroupRes;
    private static String clientClassPublicRes;
    private static String unconditionalRes;

    // Conjunctive / disjunctive / extension fixtures
    private static String conjunctiveCondRes;
    private static String disjunctiveAuthRes;
    private static String mixedKnownUnknownCondRes;
    private static String unknownOnlyCondRes;

    // CRUD, inheritance, control, WAC-Allow fixtures
    private static String inheritedContainer;
    private static String inheritedChildRes;
    private static String conditionalContainer;
    private static String conditionalContainerChildExistingRes;
    private static String conditionalContainerChildNewRes;
    private static String conditionalControlRes;
    private static String conditionalControlAcl;
    private static String mixedPrivilegesRes;

    private static String patchInsert;

    private static WacMapping envResourceAclMap;
    private static Map<String, Dataset> envResourceMap;
    private static AuthorizationEvaluator evaluator;
    private static AuthorizationEvaluator evaluatorNoConditions;

    private static Map<String, String> attrsClientA;
    private static Map<String, String> attrsClientB;
    private static Map<String, String> attrsClientC;
    private static Map<String, String> attrsEmpty;

    private static void putResource(String uri, String ttl) {
        Dataset ds = DatasetFactory.create();
        if (ttl != null && !ttl.isEmpty()) {
            Model model = ds.getDefaultModel();
            InputStream stream = new ByteArrayInputStream(ttl.getBytes(StandardCharsets.UTF_8));
            RDFDataMgr.read(model, stream, uri, Lang.TTL);
        }
        envResourceMap.put(uri, ds);
    }

    private static void putEmptyResource(String uri) {
        putResource(uri, null);
    }

    private static Map<String, Set<String>> parseWacAllow(String header) {
        Map<String, Set<String>> result = new HashMap<>();
        if (header == null || header.isBlank()) {
            return result;
        }
        Matcher matcher = WAC_ALLOW_PARAM.matcher(header);
        while (matcher.find()) {
            String groupName = matcher.group(1);
            String modesStr = matcher.group(2).trim();
            Set<String> modes = modesStr.isEmpty()
                    ? Collections.emptySet()
                    : new HashSet<>(Arrays.asList(modesStr.split("\\s+")));
            result.put(groupName, modes);
        }
        return result;
    }

    private static Set<String> modes(String... values) {
        return new HashSet<>(Arrays.asList(values));
    }

    @BeforeClass
    public static void setUp() {
        envResourceMap = new HashMap<>();
        envResourceAclMap = new WacMapping() {
            static final String ACL_SUFFIX = ".acl";

            @Override
            public String getAcl(String resource) {
                String res = resource.split("#")[0];
                return res.endsWith(ACL_SUFFIX) ? res : res + ACL_SUFFIX;
            }

            @Override
            public String getResource(String acl) {
                String res = acl.split("#")[0];
                return res.endsWith(ACL_SUFFIX)
                        ? res.substring(0, res.length() - ACL_SUFFIX.length())
                        : res;
            }
        };

        address = "http://example.org/client-cond/";
        putEmptyResource(address);

        webid = address + "webid";
        otherWebid = address + "otherWebid";

        clientA = "http://example.org/apps/a#id";
        clientB = "http://example.org/apps/b#id";
        clientC = "http://example.org/apps/c#id";

        attrsClientA = Map.of(ClientConditionEvaluator.CLIENT_ID, clientA);
        attrsClientB = Map.of(ClientConditionEvaluator.CLIENT_ID, clientB);
        attrsClientC = Map.of(ClientConditionEvaluator.CLIENT_ID, clientC);
        attrsEmpty = Collections.emptyMap();

        // Client group containing clientA and clientC (not clientB)
        clientGroup = address + "clientGroup";
        putResource(clientGroup, String.format(
                """
                    @prefix vcard: <http://www.w3.org/2006/vcard/ns#> .
                    <%s#trusted> a vcard:Group ;
                        vcard:hasMember <%s>, <%s> .
                """, clientGroup, clientA, clientC));

        /*
         * 1. acl:client (single value)
         */
        singleClientRes = address + "singleClient";
        putEmptyResource(singleClientRes);
        putResource(singleClientRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [
                            a acl:ClientCondition ;
                            acl:client <%s>
                        ] .
                """, webid, singleClientRes, clientA));

        /*
         * 2. acl:client (multiple values on one condition)
         */
        multiClientRes = address + "multiClient";
        putEmptyResource(multiClientRes);
        putResource(multiClientRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [
                            a acl:ClientCondition ;
                            acl:client <%s>, <%s>
                        ] .
                """, webid, multiClientRes, clientA, clientB));

        /*
         * 3. Named IRI condition node (instead of blank node)
         */
        namedNodeCondRes = address + "namedNodeCond";
        putEmptyResource(namedNodeCondRes);
        putResource(namedNodeCondRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition <#cond> .
                    <#cond> a acl:ClientCondition ;
                        acl:client <%s> .
                """, webid, namedNodeCondRes, clientA));

        /*
         * 4. acl:clientGroup
         */
        clientGroupRes = address + "clientGroupRes";
        putEmptyResource(clientGroupRes);
        putResource(clientGroupRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [
                            a acl:ClientCondition ;
                            acl:clientGroup <%s#trusted>
                        ] .
                """, webid, clientGroupRes, clientGroup));

        /*
         * 5. acl:clientClass foaf:Agent
         */
        clientClassPublicRes = address + "clientClassPublic";
        putEmptyResource(clientClassPublicRes);
        putResource(clientClassPublicRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    @prefix foaf: <http://xmlns.com/foaf/0.1/> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [
                            a acl:ClientCondition ;
                            acl:clientClass foaf:Agent
                        ] .
                """, webid, clientClassPublicRes));

        /*
         * 6. Condition-less Authorization
         */
        unconditionalRes = address + "unconditional";
        putEmptyResource(unconditionalRes);
        putResource(unconditionalRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read .
                """, webid, unconditionalRes));

        /*
         * 7. Conjunctive conditions on a single Authorization:
         *    cond1 allows {clientA, clientB}; cond2 (group) allows {clientA, clientC}
         *    -> intersection is {clientA} only
         */
        conjunctiveCondRes = address + "conjunctiveCond";
        putEmptyResource(conjunctiveCondRes);
        putResource(conjunctiveCondRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition
                            [ a acl:ClientCondition ; acl:client <%s>, <%s> ] ,
                            [ a acl:ClientCondition ; acl:clientGroup <%s#trusted> ] .
                """, webid, conjunctiveCondRes, clientA, clientB, clientGroup));

        /*
         * 8. Disjunctive Authorizations (two rules with different client conditions)
         */
        disjunctiveAuthRes = address + "disjunctiveAuth";
        putEmptyResource(disjunctiveAuthRes);
        putResource(disjunctiveAuthRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth1> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                    <#auth2> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                """, webid, disjunctiveAuthRes, clientA, webid, disjunctiveAuthRes, clientB));

        /*
         * 9. Mixed signalled + unsignalled (unknown/foreign) conditions
         */
        mixedKnownUnknownCondRes = address + "mixedKnownUnknownCond";
        putEmptyResource(mixedKnownUnknownCondRes);
        putResource(mixedKnownUnknownCondRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    @prefix ex: <http://example.org/ext#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition
                            [ a acl:ClientCondition ; acl:client <%s> ] ,
                            [ a ex:UnsupportedCondition ; ex:param "ignored" ] .
                """, webid, mixedKnownUnknownCondRes, clientA));

        /*
         * 10. Foreign/unsignalled condition only (without explicit a acl:Condition)
         */
        unknownOnlyCondRes = address + "unknownOnlyCond";
        putEmptyResource(unknownOnlyCondRes);
        putResource(unknownOnlyCondRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    @prefix ex: <http://example.org/ext#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [ a ex:UnsupportedCondition ; ex:param "ignored" ] .
                """, webid, unknownOnlyCondRes));

        /*
         * 11. Inherited acl:default with ClientCondition
         */
        inheritedContainer = address + "inheritedContainer/";
        inheritedChildRes = inheritedContainer + "child";
        putEmptyResource(inheritedContainer);
        putEmptyResource(inheritedChildRes);
        putResource(inheritedContainer + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:default <%s> ;
                        acl:mode acl:Read ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                """, webid, inheritedContainer, clientA));

        /*
         * 12. Container-dependent PUT create / DELETE with ClientCondition on container
         */
        conditionalContainer = address + "conditionalContainer/";
        conditionalContainerChildExistingRes = conditionalContainer + "existing";
        conditionalContainerChildNewRes = conditionalContainer + "newRes";
        putEmptyResource(conditionalContainer);
        putEmptyResource(conditionalContainerChildExistingRes);
        putResource(conditionalContainer + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Write ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                """, webid, conditionalContainer, clientA));
        // Existing child has unconditional Write
        putResource(conditionalContainerChildExistingRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Write .
                """, webid, conditionalContainerChildExistingRes));
        // Non-existent child has unconditional Write
        putResource(conditionalContainerChildNewRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Write .
                """, webid, conditionalContainerChildNewRes));

        /*
         * 13. acl:Control with ClientCondition
         */
        conditionalControlRes = address + "conditionalControl";
        conditionalControlAcl = conditionalControlRes + ".acl";
        putEmptyResource(conditionalControlRes);
        putResource(conditionalControlAcl, String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#auth> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Control ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                """, webid, conditionalControlRes, clientA));

        /*
         * 14. Mixed unconditional Read + client-constrained Write (for WAC-Allow)
         */
        mixedPrivilegesRes = address + "mixedPrivileges";
        putEmptyResource(mixedPrivilegesRes);
        putResource(mixedPrivilegesRes + ".acl", String.format(
                """
                    @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                    <#read> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Read .
                    <#write> a acl:Authorization ;
                        acl:agent <%s> ;
                        acl:accessTo <%s> ;
                        acl:mode acl:Write ;
                        acl:condition [ a acl:ClientCondition ; acl:client <%s> ] .
                """, webid, mixedPrivilegesRes, webid, mixedPrivilegesRes, clientA));

        patchInsert = """
                @prefix solid: <http://www.w3.org/ns/solid/terms#> .
                @prefix ex: <http://www.example.org/terms#> .
                _:add a solid:InsertDeletePatch ;
                  solid:inserts { ex:alice ex:givenName "Alex" . } .
                """;

        evaluator = new AuthorizationEvaluator(
                envResourceMap,
                envResourceAclMap,
                List.of(new ClientConditionEvaluator()));
        evaluatorNoConditions = new AuthorizationEvaluator(
                envResourceMap,
                envResourceAclMap);
    }

    /* =========================================================================
     * CONDITION DISCOVERY
     * ========================================================================= */

    @Test
    public void testSupportedConditionTypesContainsClientCondition() {
        assertTrue(evaluator.getSupportedConditionTypes().contains(ACL_CLIENT_CONDITION));
    }

    @Test
    public void testSupportedConditionTypesEmptyWhenNoEvaluatorsRegistered() {
        assertFalse(evaluatorNoConditions.getSupportedConditionTypes().contains(ACL_CLIENT_CONDITION));
    }

    /* =========================================================================
     * acl:client
     * ========================================================================= */

    @Test
    public void testClientMatchAllowed() {
        assertTrue(evaluator.isAuthorized(singleClientRes, GET, "", webid, attrsClientA));
    }

    @Test
    public void testClientMismatchDenied() {
        assertFalse(evaluator.isAuthorized(singleClientRes, GET, "", webid, attrsClientB));
    }

    @Test
    public void testClientMissingDenied() {
        assertFalse(evaluator.isAuthorized(singleClientRes, GET, "", webid, attrsEmpty));
    }

    @Test
    public void testClientMatchWithWrongAgentDenied() {
        assertFalse(evaluator.isAuthorized(singleClientRes, GET, "", otherWebid, attrsClientA));
    }

    @Test
    public void testClientMatchUnauthenticatedDenied() {
        assertFalse(evaluator.isAuthorized(singleClientRes, GET, "", null, attrsClientA));
    }

    @Test
    public void testMultipleClientsOnSingleCondition() {
        assertTrue(evaluator.isAuthorized(multiClientRes, GET, "", webid, attrsClientA));
        assertTrue(evaluator.isAuthorized(multiClientRes, GET, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(multiClientRes, GET, "", webid, attrsClientC));
        assertFalse(evaluator.isAuthorized(multiClientRes, GET, "", webid, attrsEmpty));
    }

    @Test
    public void testNamedIriConditionNode() {
        assertTrue(evaluator.isAuthorized(namedNodeCondRes, GET, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(namedNodeCondRes, GET, "", webid, attrsClientB));
    }

    /* =========================================================================
     * acl:clientGroup
     * ========================================================================= */

    @Test
    public void testClientGroupMemberAllowed() {
        assertTrue(evaluator.isAuthorized(clientGroupRes, GET, "", webid, attrsClientA));
        assertTrue(evaluator.isAuthorized(clientGroupRes, GET, "", webid, attrsClientC));
    }

    @Test
    public void testClientGroupNonMemberDenied() {
        assertFalse(evaluator.isAuthorized(clientGroupRes, GET, "", webid, attrsClientB));
    }

    @Test
    public void testClientGroupMissingClientDenied() {
        assertFalse(evaluator.isAuthorized(clientGroupRes, GET, "", webid, attrsEmpty));
    }

    /* =========================================================================
     * acl:clientClass
     * ========================================================================= */

    @Test
    public void testClientClassFoafAgentWithIdentifiedClientAllowed() {
        assertTrue(evaluator.isAuthorized(clientClassPublicRes, GET, "", webid, attrsClientB));
    }

    @Test
    public void testClientClassFoafAgentWithMissingClientAllowed() {
        assertTrue(evaluator.isAuthorized(clientClassPublicRes, GET, "", webid, attrsEmpty));
    }

    /* =========================================================================
     * UNCONDITIONAL AUTHORIZATION
     * ========================================================================= */

    @Test
    public void testUnconditionalAuthorizationAllowsWithOrWithoutClient() {
        assertTrue(evaluator.isAuthorized(unconditionalRes, GET, "", webid, attrsClientA));
        assertTrue(evaluator.isAuthorized(unconditionalRes, GET, "", webid, attrsEmpty));
    }

    /* =========================================================================
     * CONJUNCTIVE & DISJUNCTIVE SEMANTICS
     * ========================================================================= */

    @Test
    public void testConjunctiveConditionsAllSatisfiedAllowed() {
        assertTrue(evaluator.isAuthorized(conjunctiveCondRes, GET, "", webid, attrsClientA));
    }

    @Test
    public void testConjunctiveConditionsFirstOnlySatisfiedDenied() {
        assertFalse(evaluator.isAuthorized(conjunctiveCondRes, GET, "", webid, attrsClientB));
    }

    @Test
    public void testConjunctiveConditionsSecondOnlySatisfiedDenied() {
        assertFalse(evaluator.isAuthorized(conjunctiveCondRes, GET, "", webid, attrsClientC));
    }

    @Test
    public void testDisjunctiveAuthorizationsMatchesEitherRule() {
        assertTrue(evaluator.isAuthorized(disjunctiveAuthRes, GET, "", webid, attrsClientA));
        assertTrue(evaluator.isAuthorized(disjunctiveAuthRes, GET, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(disjunctiveAuthRes, GET, "", webid, attrsClientC));
    }

    /* =========================================================================
     * UNSIGNALLED / UNSUPPORTED CONDITION TYPES (§5.3.2, §7.3)
     * ========================================================================= */

    @Test
    public void testUnsupportedConditionIgnoredAlongsideSupportedCondition() {
        assertTrue(evaluator.isAuthorized(mixedKnownUnknownCondRes, GET, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(mixedKnownUnknownCondRes, GET, "", webid, attrsClientB));
    }

    @Test
    public void testUnsupportedConditionOnlyIsIgnored() {
        assertTrue(evaluator.isAuthorized(unknownOnlyCondRes, GET, "", webid, attrsClientB));
        assertTrue(evaluator.isAuthorized(unknownOnlyCondRes, GET, "", webid, attrsEmpty));
    }

    @Test
    public void testClientConditionIgnoredWhenNotSignalledByEvaluator() {
        assertTrue(evaluatorNoConditions.isAuthorized(singleClientRes, GET, "", webid, attrsClientB));
        assertTrue(evaluatorNoConditions.isAuthorized(singleClientRes, GET, "", webid, attrsEmpty));
    }

    /* =========================================================================
     * INHERITANCE, CRUD, CONTROL & WAC-ALLOW INTEGRATION
     * ========================================================================= */

    @Test
    public void testInheritedDefaultWithClientCondition() {
        assertTrue(evaluator.isAuthorized(inheritedChildRes, GET, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(inheritedChildRes, GET, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(inheritedChildRes, GET, "", webid, attrsEmpty));
    }

    @Test
    public void testDeleteChecksClientConditionOnParentContainer() {
        assertTrue(evaluator.isAuthorized(conditionalContainerChildExistingRes, DELETE, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(conditionalContainerChildExistingRes, DELETE, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(conditionalContainerChildExistingRes, DELETE, "", webid, attrsEmpty));
    }

    @Test
    public void testPutCreateChecksClientConditionOnParentContainer() {
        assertTrue(evaluator.isAuthorized(conditionalContainerChildNewRes, PUT, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(conditionalContainerChildNewRes, PUT, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(conditionalContainerChildNewRes, PUT, "", webid, attrsEmpty));
    }

    @Test
    public void testPatchUpdateExistingDoesNotRequireContainerCondition() {
        assertTrue(evaluator.isAuthorized(conditionalContainerChildExistingRes, PATCH, patchInsert, webid, attrsClientB));
    }

    @Test
    public void testControlWithClientCondition() {
        assertTrue(evaluator.isAuthorized(conditionalControlAcl, GET, "", webid, attrsClientA));
        assertTrue(evaluator.isAuthorized(conditionalControlAcl, PUT, "", webid, attrsClientA));
        assertFalse(evaluator.isAuthorized(conditionalControlAcl, GET, "", webid, attrsClientB));
        assertFalse(evaluator.isAuthorized(conditionalControlAcl, PUT, "", webid, attrsClientB));
        assertTrue(evaluator.evaluateAccessPrivileges(conditionalControlAcl, webid, attrsClientA).allows(AccessMode.CONTROL));
        assertFalse(evaluator.evaluateAccessPrivileges(conditionalControlAcl, webid, attrsClientB).allows(AccessMode.CONTROL));
    }

    @Test
    public void testAccessPrivilegesAndWacAllowReflectClientCondition() {
        AccessPrivileges privA = evaluator.evaluateAccessPrivileges(mixedPrivilegesRes, webid, attrsClientA);
        assertTrue(privA.allows(AccessMode.READ));
        assertTrue(privA.allows(AccessMode.WRITE));
        assertTrue(privA.allows(AccessMode.APPEND));
        Map<String, Set<String>> headerA = parseWacAllow(privA.toWacAllowHeader());
        assertTrue(headerA.getOrDefault("user", Collections.emptySet()).contains("read"));
        assertTrue(headerA.getOrDefault("user", Collections.emptySet()).contains("write"));

        AccessPrivileges privB = evaluator.evaluateAccessPrivileges(mixedPrivilegesRes, webid, attrsClientB);
        assertTrue(privB.allows(AccessMode.READ));
        assertFalse(privB.allows(AccessMode.WRITE));
        assertFalse(privB.allows(AccessMode.APPEND));
        Map<String, Set<String>> headerB = parseWacAllow(privB.toWacAllowHeader());
        assertEquals(modes("read"), headerB.get("user"));

        AccessPrivileges privEmpty = evaluator.evaluateAccessPrivileges(mixedPrivilegesRes, webid, attrsEmpty);
        assertTrue(privEmpty.allows(AccessMode.READ));
        assertFalse(privEmpty.allows(AccessMode.WRITE));
    }
}