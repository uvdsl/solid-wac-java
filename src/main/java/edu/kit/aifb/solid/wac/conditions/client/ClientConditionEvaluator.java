package edu.kit.aifb.solid.wac.conditions.client;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;
import org.apache.jena.query.QuerySolution;
import org.apache.jena.query.QuerySolutionMap;
import org.apache.jena.query.ResultSet;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.ResourceFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.kit.aifb.solid.wac.Namespaces;
import edu.kit.aifb.solid.wac.VcardGroup;
import edu.kit.aifb.solid.wac.conditions.ConditionEvaluator;

public class ClientConditionEvaluator implements ConditionEvaluator {

    public static final String CLIENT_ID = Namespaces.ACL + "client";
    private static final String CONDITION_TYPE = Namespaces.ACL + "ClientCondition";

    @Override
    public String getConditionType() {
        return CONDITION_TYPE;
    }

    @Override
    public boolean evaluate(Dataset effectiveAcl,
            RDFNode condition,
            Map<String, String> conditionAttributes,
            Map<String, Dataset> resourceMap) {
        String clientId = conditionAttributes != null ? conditionAttributes.get(CLIENT_ID) : null;

        QuerySolutionMap initialBinding = new QuerySolutionMap();
        initialBinding.add("condition", condition);

        // let's check if we need to check for specific client at all
        // such that we only do one query in any case

        // no clientId, just check public
        if (clientId == null) {
            String sparql = String.format("""
                    PREFIX acl:  <%s>
                    PREFIX foaf: <http://xmlns.com/foaf/0.1/>
                    ASK WHERE {
                        ?condition acl:clientClass foaf:Agent .
                    }
                    """, Namespaces.ACL);
            try (QueryExecution qexec = QueryExecutionFactory.create(
                    sparql, effectiveAcl.getDefaultModel(), initialBinding)) {
                return qexec.execAsk();
            }
        }

        // clientId, bind and check
        initialBinding.add("client", ResourceFactory.createResource(clientId));
        String sparql = String.format("""
                PREFIX acl:  <%s>
                PREFIX foaf: <http://xmlns.com/foaf/0.1/>
                SELECT DISTINCT ?isDirectMatch ?clientGroup WHERE {
                    {
                        ?condition acl:clientClass foaf:Agent .
                        BIND(true AS ?isDirectMatch)
                    }
                    UNION
                    {
                        ?condition acl:client ?client .
                        BIND(true AS ?isDirectMatch)
                    }
                    UNION
                    {
                        ?condition acl:clientGroup ?clientGroup .
                        BIND(false AS ?isDirectMatch)
                    }
                }
                """, Namespaces.ACL);

        List<String> candidateGroups = new ArrayList<>();
        try (QueryExecution qexec = QueryExecutionFactory.create(
                sparql, effectiveAcl.getDefaultModel(), initialBinding)) {
            ResultSet results = qexec.execSelect();
            while (results.hasNext()) {
                QuerySolution mapping = results.next();
                if (mapping.getLiteral("isDirectMatch").getBoolean()) {
                    return true;
                }
                RDFNode groupNode = mapping.get("clientGroup");
                if (groupNode != null && groupNode.isURIResource()) {
                    candidateGroups.add(groupNode.asResource().getURI());
                }
            }
        }

        for (String groupUri : candidateGroups) {
            if (VcardGroup.isMemberOfGroup(groupUri, clientId, resourceMap)) {
                return true;
            }
        }
        return false;
    }

}
