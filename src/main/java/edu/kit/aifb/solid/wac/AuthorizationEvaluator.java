package edu.kit.aifb.solid.wac;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.DatasetFactory;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;
import org.apache.jena.query.QuerySolution;
import org.apache.jena.query.QuerySolutionMap;
import org.apache.jena.query.ResultSet;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.riot.RDFLanguages;
import org.apache.jena.riot.RDFParser;
import org.apache.jena.riot.system.ErrorHandlerFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.kit.aifb.solid.wac.conditions.ConditionEvaluator;

public class AuthorizationEvaluator {

    private static final Logger LOG = LoggerFactory.getLogger(AuthorizationEvaluator.class);
    private static final Pattern N3_BLOCK_PATTERN = Pattern.compile("\\{[^{}]*\\}");

    private final Map<String, Dataset> resourceMap;
    private final WacMapping resourceAclMap;
    private final Map<String, ConditionEvaluator> conditionEvaluators;

    private record EffectiveAcl(Dataset dataset, String primaryResource, boolean inherited) {
    }

    private record CandidateAuthorization(RDFNode authz, AccessMode mode, boolean isForPublic, String agentGroupUri) {
    }

    private record ConditionRef(RDFNode node, String typeUri) {
    }

    public AuthorizationEvaluator(
            Map<String, Dataset> resourceMap,
            WacMapping resourceAclMap,
            Collection<ConditionEvaluator> evaluators) {
        this.resourceMap = resourceMap;
        this.resourceAclMap = resourceAclMap;
        Map<String, ConditionEvaluator> map = new HashMap<>();
        for (ConditionEvaluator evaluator : evaluators) {
            map.put(evaluator.getConditionType(), evaluator);
        }
        this.conditionEvaluators = Collections.unmodifiableMap(map);
    }

    public AuthorizationEvaluator(
            Map<String, Dataset> resourceMap,
            WacMapping resourceAclMap) {
        this(resourceMap, resourceAclMap, Collections.emptyList());
    }

    /**
     * Supported condition type IRIs for Link header condition advertisment
     */
    public Set<String> getSupportedConditionTypes() {
        return conditionEvaluators.keySet();
    }

    // --- Helper Methods ---

    private boolean isAclResource(String resource) {
        return resource.equals(resourceAclMap.getAcl(resource));
    }

    private Optional<String> parentContainerOf(String uri) {
        String trimmed = uri.endsWith("/") ? uri.substring(0, uri.length() - 1) : uri;
        int schemeEnd = trimmed.indexOf("://");
        int lastSlash = trimmed.lastIndexOf('/');
        if (lastSlash <= schemeEnd + 2) {
            return Optional.empty();
        }
        return Optional.of(trimmed.substring(0, lastSlash + 1));
    }

    /**
     * Adds acl:Append on the immediate parent container
     * (and any missing intermediate containers up to the closest existing ancestor
     * container).
     */
    private void addParentCreationRequirements(String resource, Map<String, AccessMode> required) {
        Optional<String> parent = parentContainerOf(resource);
        while (parent.isPresent()) {
            String container = parent.get();
            required.put(container, AccessMode.APPEND);
            if (resourceMap.containsKey(container)) {
                break;
            }
            parent = parentContainerOf(container);
        }
    }

    private boolean isNonDeletingPatch(String body) {
        if (body == null) {
            return true;
        }
        String sanitized = body;
        Matcher matcher = N3_BLOCK_PATTERN.matcher(sanitized);
        while (matcher.find()) {
            sanitized = matcher.replaceAll("_:placeholder ");
            matcher = N3_BLOCK_PATTERN.matcher(sanitized);
        }
        InputStream in = new ByteArrayInputStream(sanitized.getBytes(StandardCharsets.UTF_8));
        Model model = RDFParser.create()
                .source(in)
                .lang(RDFLanguages.TRIG)
                .errorHandler(ErrorHandlerFactory.errorHandlerStrict)
                .toModel();
        String queryString = String.format("""
                PREFIX solid: <%s>
                ASK {
                    ?patch solid:deletes ?something .
                }
                """, Namespaces.SOLID);
        try (QueryExecution qexec = QueryExecutionFactory.create(queryString, model)) {
            return !qexec.execAsk();
        }
    }

    // --- Effective ACL Resource (§5.1) ---

    private EffectiveAcl findEffectiveAclResource(String resource) {
        String current = resource;
        boolean inherited = false;
        while (true) {
            String aclUri = resourceAclMap.getAcl(current);
            Dataset aclDataset = aclUri != null ? resourceMap.get(aclUri) : null;
            if (aclDataset != null) {
                return new EffectiveAcl(aclDataset, current, inherited);
            }
            Optional<String> parent = parentContainerOf(current);
            if (parent.isEmpty()) {
                return new EffectiveAcl(DatasetFactory.create(), current, true);
            }
            current = parent.get();
            inherited = true;
        }
    }

    // --- Resource + Parent-Container Requirements (§5.3.1) ---

    private Map<String, AccessMode> requiredAccessModes(String resource, String method, String body) {
        Map<String, AccessMode> required = new LinkedHashMap<>();

        if (isAclResource(resource)) {
            required.put(resourceAclMap.getResource(resource), AccessMode.CONTROL);
            return required;
        }

        switch (method) {
            case "GET", "HEAD" -> required.put(resource, AccessMode.READ);
            case "POST" -> required.put(resource, AccessMode.APPEND);
            case "PUT" -> {
                required.put(resource, AccessMode.WRITE);
                if (!resourceMap.containsKey(resource)) {
                    addParentCreationRequirements(resource, required);
                }
            }
            case "PATCH" -> {
                AccessMode mode = isNonDeletingPatch(body) ? AccessMode.APPEND : AccessMode.WRITE;
                required.put(resource, mode);
                if (!resourceMap.containsKey(resource)) {
                    addParentCreationRequirements(resource, required);
                }
            }
            case "DELETE" -> {
                required.put(resource, AccessMode.WRITE);
                parentContainerOf(resource).ifPresent(parent -> required.put(parent, AccessMode.WRITE));
            }
            default -> throw new IllegalArgumentException("Unknown HTTP method: " + method);
        }

        return required;
    }

    // --- Access Authorization (for request) ---

    /**
     * Evaluates all Resource + Parent-Container access requirements for a request
     * (§5.3.1).
     * 
     * This is the main game, checking whether a request is authorized or not.
     */
    public boolean isAuthorized(String resource,
            String method,
            String body,
            String webid,
            Map<String, String> requestContextAttributes) {
        Map<String, AccessMode> requirements = requiredAccessModes(resource, method, body);
        for (Map.Entry<String, AccessMode> requirement : requirements.entrySet()) {
            AccessPrivileges privileges = evaluateAccessPrivileges(requirement.getKey(), webid,
                    requestContextAttributes);
            if (!privileges.allows(requirement.getValue())) {
                LOG.debug("Denied {} on {}: missing {} on {}",
                        method, resource, requirement.getValue(), requirement.getKey());
                return false;
            }
        }
        return true;
    }

    // --- Access Privileges (on resource) ---

    /**
     * Before checking if the request is authorized at all,
     * let's find all the Authorizations that might be applicable (Candidates)
     * for the given request target and request agent.
     */
    private List<CandidateAuthorization> queryCandidates(EffectiveAcl effectiveAcl, String webid) {
        String targetPredicate = effectiveAcl.inherited ? "acl:default" : "acl:accessTo";

        String sparql;
        if (webid == null) {
            sparql = String.format("""
                    PREFIX acl:  <%s>
                    PREFIX foaf: <http://xmlns.com/foaf/0.1/>
                    SELECT DISTINCT ?authz ?mode ?permissionGroup ?agentGroup WHERE {
                        ?authz a acl:Authorization ;
                               %s ?target ;
                               acl:mode ?mode ;
                               acl:agentClass foaf:Agent .
                        BIND("public" AS ?permissionGroup)
                    }
                    """, Namespaces.ACL, targetPredicate);
        } else {
            sparql = String.format("""
                    PREFIX acl:  <%s>
                    PREFIX foaf: <http://xmlns.com/foaf/0.1/>
                    SELECT DISTINCT ?authz ?mode ?permissionGroup ?agentGroup WHERE {
                        ?authz a acl:Authorization ;
                               %s ?target ;
                               acl:mode ?mode .
                        {
                            ?authz acl:agentClass foaf:Agent .
                            BIND("public" AS ?permissionGroup)
                        }
                        UNION
                        {
                            ?authz acl:agentClass acl:AuthenticatedAgent .
                            BIND("user" AS ?permissionGroup)
                        }
                        UNION
                        {
                            ?authz acl:agent ?webid .
                            BIND("user" AS ?permissionGroup)
                        }
                        UNION
                        {
                            ?authz acl:agentGroup ?agentGroup .
                            BIND("user" AS ?permissionGroup)
                        }
                    }
                    """, Namespaces.ACL, targetPredicate);
        }

        // create SPARQL query to find potential Authorizations
        // and their modes (and conditions)
        // for target resource and requesting agent (public/webid)
        ParameterizedSparqlString pss = new ParameterizedSparqlString(sparql);
        pss.setIri("target", effectiveAcl.primaryResource);
        if (webid != null) {
            pss.setIri("webid", webid);
        }

        List<CandidateAuthorization> matches = new ArrayList<>();
        try (QueryExecution qexec = QueryExecutionFactory.create(pss.asQuery(), effectiveAcl.dataset)) {
            ResultSet results = qexec.execSelect();
            while (results.hasNext()) {
                QuerySolution mapping = results.next();
                RDFNode modeNode = mapping.get("mode");
                if (modeNode == null || !modeNode.isURIResource()) {
                    continue;
                }
                Optional<AccessMode> mode = AccessMode.from(modeNode.asResource().getURI());
                if (mode.isEmpty()) {
                    continue; // ignore unknown extension modes (§7.2)
                }
                RDFNode authz = mapping.get("authz");
                boolean isPublic = "public".equals(mapping.getLiteral("permissionGroup").getString());
                RDFNode groupNode = mapping.get("agentGroup");
                String groupUri = (groupNode != null && groupNode.isURIResource())
                        ? groupNode.asResource().getURI()
                        : null;
                matches.add(new CandidateAuthorization(authz, mode.get(), isPublic, groupUri));
            }
        }
        return matches;
    }

    /**
     * Computes all effective user and public access modes
     * for the request target and request agent,
     * e.g., for WAC-Allow header and for further Authorization checking.
     * 
     * To this end, let's first get the potentially applicable Authorizations
     * (Candidates), and then check whether group membership and conditions
     * are satisfied.
     * 
     * Then collect access modes for user and public.
     */
    public AccessPrivileges evaluateAccessPrivileges(String resource,
            String webid,
            Map<String, String> requestContextAttributes) {
        EnumSet<AccessMode> userModes = EnumSet.noneOf(AccessMode.class);
        EnumSet<AccessMode> publicModes = EnumSet.noneOf(AccessMode.class);

        String target = isAclResource(resource) ? resourceAclMap.getResource(resource) : resource;
        EffectiveAcl effectiveAcl = findEffectiveAclResource(target);

        List<CandidateAuthorization> candidates = queryCandidates(effectiveAcl, webid);
        if (candidates.isEmpty()) {
            return new AccessPrivileges(Collections.emptySet(), Collections.emptySet());
        }

        // 1. Filter out those Authorizations where acl:agentGroup but webid not member
        // to keep only those Authorizations where the access subject "matches"
        Map<String, Boolean> groupCache = new HashMap<>();
        List<CandidateAuthorization> subjectMatched = new ArrayList<>(candidates.size());
        for (CandidateAuthorization candidate : candidates) {
            if (candidate.agentGroupUri == null) {
                subjectMatched.add(candidate);
            } else {
                boolean isMember = groupCache.computeIfAbsent(
                        candidate.agentGroupUri,
                        groupUri -> VcardGroup.isMemberOfGroup(groupUri, webid, resourceMap));
                if (isMember) {
                    subjectMatched.add(candidate);
                }
            }
        }

        // 2. Evaluate supported acl:condition entries conjunctively (§5.3.2)
        Map<RDFNode, Boolean> satisfiedConditionCache = new HashMap<>();
        for (CandidateAuthorization candidate : subjectMatched) {
            // to filter out those authorizations where conditions are not met
            boolean ok = satisfiedConditionCache.computeIfAbsent(
                    candidate.authz,
                    a -> requestIsSatisfyingAllConditions(
                            effectiveAcl.dataset,
                            querySupportedConditions(effectiveAcl.dataset, a),
                            requestContextAttributes));
            if (!ok) {
                continue;
            }

            LOG.debug("Matched Authorization {} granting {} ({}) on {} (effective target {}, inherited={})",
                    candidate.authz, candidate.mode, candidate.isForPublic ? "public" : "user", target,
                    effectiveAcl.primaryResource, effectiveAcl.inherited);

            // 3. Collect access modes
            userModes.add(candidate.mode);
            if (candidate.isForPublic) {
                publicModes.add(candidate.mode);
            }
        }

        return new AccessPrivileges(userModes, publicModes);
    }

    // --- Condition Evaluation (§5.3.2 / §7.3) ---

    /**
     * @return Map<AuthorizationNode,(ConditionNode,ConditionType)>
     */
    private List<ConditionRef> querySupportedConditions(Dataset aclDataset, RDFNode authz) {
        String sparql = String.format("""
                PREFIX acl: <%s>
                SELECT ?condition ?conditionType WHERE {
                    ?authz acl:condition ?condition .
                    ?condition a ?conditionType .
                }
                """, Namespaces.ACL);

        QuerySolutionMap binding = new QuerySolutionMap();
        binding.add("authz", authz);

        List<ConditionRef> refs = new ArrayList<>();
        try (QueryExecution qexec = QueryExecution.dataset(aclDataset)
                .query(sparql)
                .substitution(binding)
                .build()) {
            ResultSet results = qexec.execSelect();
            while (results.hasNext()) {
                QuerySolution mapping = results.next();
                RDFNode typeNode = mapping.get("conditionType");
                if (typeNode == null || !typeNode.isURIResource()) {
                    continue;
                }
                String typeUri = typeNode.asResource().getURI();
                if (!conditionEvaluators.containsKey(typeUri)) {
                    continue;
                }
                refs.add(new ConditionRef(mapping.get("condition"), typeUri));
            }
        }
        return refs;
    }

    /**
     * To check if request context attributes satisfy
     * all condition details of a given condition
     */
    private boolean requestIsSatisfyingAllConditions(Dataset aclDataset,
            List<ConditionRef> conditions,
            Map<String, String> requestContextAttributes) {
        if (conditions == null || conditions.isEmpty()) {
            return true;
        }
        for (ConditionRef ref : conditions) {
            ConditionEvaluator evaluator = conditionEvaluators.get(ref.typeUri);
            if (!evaluator.evaluate(aclDataset, ref.node, requestContextAttributes, resourceMap)) {
                return false;
            }
        }
        return true;
    }

    // --- Quality of life ---

    public boolean isAuthorized(String resource, String method, String body, String webid) {
        return isAuthorized(resource, method, body, webid, Collections.emptyMap());
    }

    /**
     * Access priviliges of user and public on {@code resource}, e.g., for Wac-Allow
     * header
     */
    public AccessPrivileges evaluateAccessPrivileges(String resource, String webid) {
        return evaluateAccessPrivileges(resource, webid, Collections.emptyMap());
    }
}