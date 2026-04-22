package edu.kit.aifb.solid.wac.query.conditions.client;

public interface ClientConditionEngine {

    /**
     * Set the clientId of the accessing client. Remains {@code null} if unknown.
     *
     * @param clientId
     * @return the builder
     */
    public ClientConditionEngine withClient(String clientId);
}
