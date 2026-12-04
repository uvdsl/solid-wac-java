package edu.kit.aifb.solid.wac;

import java.util.Map;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.ParameterizedSparqlString;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class VcardGroup {

    private static final Logger LOG = LoggerFactory.getLogger(VcardGroup.class);

    public static boolean isMemberOfGroup(String groupUri, String memberUri, Map<String, Dataset> resourceMap) {
        String groupDocUri = groupUri.split("#", 2)[0];
        Dataset groupDataset = resourceMap.get(groupDocUri);
        if (groupDataset == null) {
            LOG.debug("vcard group document not found: {}", groupDocUri);
            return false;
        }
        ParameterizedSparqlString pss = new ParameterizedSparqlString("""
                PREFIX vcard: <http://www.w3.org/2006/vcard/ns#>
                ASK WHERE {
                    ?group vcard:hasMember ?member .
                }
                """);
        pss.setIri("group", groupUri);
        pss.setIri("member", memberUri);

        try (QueryExecution qexec = QueryExecutionFactory.create(pss.asQuery(), groupDataset)) {
            return qexec.execAsk();
        }
    }

}
