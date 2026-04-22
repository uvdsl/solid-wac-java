package edu.kit.aifb.solid.wac.query.core;

public interface AgentQueryEngine {

    /**
     * Set the action used to access the resource.
     *
     * @param resource
     * @param method
     * @param body
     * @return the builder
     */
    public AgentQueryEngine forRequest(String resource, String method, String body);

    /**
     * Set the webid of the accessing agent. Remains {@code null} if unknown.
     *
     * @param webid
     * @return the builder
     */
    public AgentQueryEngine byAgent(String webid);

}
