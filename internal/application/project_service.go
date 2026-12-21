package application

import (
	"context"

	"github.com/Achiket123/auth-service/internal/domain"
)

// ProjectService implements project CRUD and ownership transfer use cases.
type ProjectService struct {
	projects ProjectRepository
}

// NewProjectService constructs a ProjectService from a ProjectRepository port.
func NewProjectService(projects ProjectRepository) *ProjectService {
	return &ProjectService{projects: projects}
}

// Create validates input and creates a new project owned by ownerID.
func (s *ProjectService) Create(ctx context.Context, ownerID, rawName string, rawAuthMethods []string) (*domain.Project, error) {
	name, err := domain.ValidateProjectName(rawName)
	if err != nil {
		return nil, err
	}

	methods, err := domain.ValidateAuthMethods(rawAuthMethods)
	if err != nil {
		return nil, err
	}

	return s.projects.CreateProject(ctx, ownerID, name, methods)
}

// ListByOwner returns all projects owned by ownerID.
func (s *ProjectService) ListByOwner(ctx context.Context, ownerID string) ([]*domain.Project, error) {
	projects, err := s.projects.ListProjectsByOwner(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	if projects == nil {
		projects = []*domain.Project{}
	}
	return projects, nil
}

// GetByOwner fetches a single project owned by ownerID.
func (s *ProjectService) GetByOwner(ctx context.Context, projectID, ownerID string) (*domain.Project, error) {
	return s.projects.GetProjectByOwner(ctx, projectID, ownerID)
}

// Update validates and updates a project's name and/or selected auth methods.
func (s *ProjectService) Update(ctx context.Context, projectID, ownerID string, rawName *string, rawAuthMethods *[]string) (*domain.Project, error) {
	if rawName == nil && rawAuthMethods == nil {
		return nil, domain.ErrProjectUpdateRequired
	}

	var namePtr *string
	if rawName != nil {
		name, err := domain.ValidateProjectName(*rawName)
		if err != nil {
			return nil, err
		}
		namePtr = &name
	}

	var methods []string
	if rawAuthMethods != nil {
		validated, err := domain.ValidateAuthMethods(*rawAuthMethods)
		if err != nil {
			return nil, err
		}
		methods = validated
	}

	return s.projects.UpdateProject(ctx, projectID, ownerID, namePtr, methods)
}

// Delete removes a project owned by ownerID.
func (s *ProjectService) Delete(ctx context.Context, projectID, ownerID string) error {
	return s.projects.DeleteProject(ctx, projectID, ownerID)
}

// Transfer validates the target email and transfers ownership of a project.
func (s *ProjectService) Transfer(ctx context.Context, projectID, currentOwnerID, rawNewOwnerEmail string) (*domain.Project, error) {
	newOwnerEmail, err := domain.ValidateEmail(rawNewOwnerEmail)
	if err != nil {
		return nil, err
	}

	return s.projects.TransferProject(ctx, projectID, currentOwnerID, newOwnerEmail)
}
