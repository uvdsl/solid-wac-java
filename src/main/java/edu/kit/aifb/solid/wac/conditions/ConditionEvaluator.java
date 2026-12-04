package edu.kit.aifb.solid.wac.conditions;

import java.util.Map;

import org.apache.jena.query.Dataset;
import org.apache.jena.rdf.model.RDFNode;

public interface ConditionEvaluator {

    /**
     * Full IRI of the supported acl:Condition subclass, e.g.
     * {@code http://www.w3.org/ns/auth/acl#ClientCondition}.
     */
    String getConditionType();

    /**
     * Evaluates a single condition node against the effective ACL and request
     * attributes.
     */
    boolean evaluate(Dataset effectiveAcl,
            RDFNode condition,
            Map<String, String> conditionAttributes,
            Map<String, Dataset> resourceMap);
}